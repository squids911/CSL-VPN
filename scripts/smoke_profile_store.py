"""CI-only registry storage smoke; never reads or modifies a real profile."""
import ctypes as c
from ctypes import wintypes as w
import sys
from pathlib import Path
import winreg

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.core import ClientCore
from cslvpn_client.service_enrollment import EnrollmentJournal, EnrollmentPending, WindowsEnrollmentBackend
from cslvpn_client.service_profile import ServiceProfileStore, WindowsProfileBackend
from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal, WindowsTunnelJournalBackend
from cslvpn_client.settings import ClientState, NetworkProfile

PATH = r'SOFTWARE\CSL\VPN-Service\ProfileCIOnly'
JOURNAL = r'SOFTWARE\CSL\VPN-Service\EnrollmentCIOnly'
TUNNELS = r'SOFTWARE\CSL\VPN-Service\TunnelOwnershipCIOnly'
for path in (PATH, JOURNAL, TUNNELS):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
            raise RuntimeError('refusing to overwrite an existing registry key')
    except FileNotFoundError:
        pass

kernel = c.WinDLL('kernel32', use_last_error=True)
advapi = c.WinDLL('advapi32', use_last_error=True)
H, D = w.HANDLE, w.DWORD
class SidAndAttributes(c.Structure):
    _fields_ = [('sid', c.c_void_p), ('attributes', D)]
kernel.GetCurrentProcess.restype = H
kernel.CloseHandle.argtypes = [H]
kernel.LocalFree.argtypes = [c.c_void_p]
advapi.OpenProcessToken.argtypes = [H, D, c.POINTER(H)]
advapi.OpenProcessToken.restype = w.BOOL
advapi.ConvertStringSidToSidW.argtypes = [w.LPCWSTR, c.POINTER(c.c_void_p)]
advapi.ConvertStringSidToSidW.restype = w.BOOL
advapi.CreateRestrictedToken.argtypes = [H, D, D, c.POINTER(SidAndAttributes), D, c.c_void_p,
                                        D, c.c_void_p, c.POINTER(H)]
advapi.CreateRestrictedToken.restype = w.BOOL
advapi.ImpersonateLoggedOnUser.argtypes = [H]
advapi.ImpersonateLoggedOnUser.restype = w.BOOL
advapi.RevertToSelf.restype = w.BOOL

original, restricted, admins = H(), H(), c.c_void_p()
backend = None
journal_backend = None
created = False
journal_created = False
tunnel_backend = None
tunnel_created = False
try:
    backend = WindowsProfileBackend(path=PATH)
    created = True
    def seed():
        state = ClientState(server='https://example.test')
        state.networks['test'] = NetworkProfile(slug='test', member_id=1, agent_token='fake-token')
        return state
    store = ServiceProfileStore(backend, seed)
    core = ClientCore(state_store=store)
    core.set_server('https://new.example.test')
    backend.close()
    backend = WindowsProfileBackend(path=PATH)
    def no_seed():
        raise AssertionError('existing registry profile was overwritten')
    reopened = ServiceProfileStore(backend, no_seed).read()
    assert reopened.server == 'https://new.example.test'
    assert reopened.networks['test'].agent_token == 'fake-token'
    backend.close()
    backend = None
    journal_backend = WindowsEnrollmentBackend(path=JOURNAL)
    journal_created = True
    journal = EnrollmentJournal(journal_backend)
    record = journal.begin('https://example.test', 'test')
    journal_backend.close()
    journal_backend = WindowsEnrollmentBackend(path=JOURNAL)
    journal = EnrollmentJournal(journal_backend)
    assert journal.pending() == record
    try:
        journal.begin('https://example.test', 'test')
        raise AssertionError('pending registration did not block retry')
    except EnrollmentPending:
        pass
    assert b'password' not in journal_backend.read() and b'token' not in journal_backend.read()

    tunnel_backend = WindowsTunnelJournalBackend(path=TUNNELS)
    tunnel_created = True
    owners = TunnelOwnershipJournal(tunnel_backend)
    tunnel_name = owners.reserve('test', available=lambda _: True)
    tunnel_backend.close()
    tunnel_backend = WindowsTunnelJournalBackend(path=TUNNELS)
    owners = TunnelOwnershipJournal(tunnel_backend)
    assert owners.entries() == {'test': tunnel_name}

    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0002 | 0x0008, c.byref(original)):
        raise OSError(c.get_last_error(), 'OpenProcessToken')
    if not advapi.ConvertStringSidToSidW('S-1-5-32-544', c.byref(admins)):
        raise OSError(c.get_last_error(), 'ConvertStringSidToSidW')
    disabled = SidAndAttributes(admins, 0)
    if not advapi.CreateRestrictedToken(original, 1, 1, c.byref(disabled), 0, None, 0, None,
                                       c.byref(restricted)):
        raise OSError(c.get_last_error(), 'CreateRestrictedToken')
    if not advapi.ImpersonateLoggedOnUser(restricted):
        raise OSError(c.get_last_error(), 'ImpersonateLoggedOnUser')
    try:
        for path in (PATH, JOURNAL, TUNNELS):
            for permission in (winreg.KEY_QUERY_VALUE, winreg.KEY_SET_VALUE):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0,
                                        permission | winreg.KEY_WOW64_64KEY):
                        raise AssertionError('restricted token accessed protected data')
                except PermissionError:
                    pass
    finally:
        if not advapi.RevertToSelf():
            raise OSError(c.get_last_error(), 'RevertToSelf')
    owners.release('test', tunnel_name)
    assert owners.entries() == {}
    journal.finish(record)
    assert journal.pending() is None
    print('Protected profile and enrollment intent persistence with restricted read/write denial: OK')
finally:
    if tunnel_backend is not None:
        tunnel_backend.close()
    if journal_backend is not None:
        journal_backend.close()
    if backend is not None:
        backend.close()
    if restricted:
        kernel.CloseHandle(restricted)
    if original:
        kernel.CloseHandle(original)
    if admins:
        kernel.LocalFree(admins)
    if tunnel_created:
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, TUNNELS, winreg.KEY_WOW64_64KEY, 0)
    if journal_created:
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, JOURNAL, winreg.KEY_WOW64_64KEY, 0)
    if created:
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, PATH, winreg.KEY_WOW64_64KEY, 0)
