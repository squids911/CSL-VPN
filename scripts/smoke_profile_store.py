"""CI-only registry storage smoke; never reads or modifies a real profile."""
import ctypes as c
from ctypes import wintypes as w
import sys
from pathlib import Path
import winreg

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.core import ClientCore
from cslvpn_client.service_profile import ServiceProfileStore, WindowsProfileBackend
from cslvpn_client.settings import ClientState, NetworkProfile

PATH = r'SOFTWARE\CSL\VPN-Service\ProfileCIOnly'
try:
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PATH, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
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
created = False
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
        for permission in (winreg.KEY_QUERY_VALUE, winreg.KEY_SET_VALUE):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PATH, 0,
                                    permission | winreg.KEY_WOW64_64KEY):
                    raise AssertionError('restricted token accessed protected profile')
            except PermissionError:
                pass
    finally:
        if not advapi.RevertToSelf():
            raise OSError(c.get_last_error(), 'RevertToSelf')
    print('Protected profile storage persistence and restricted read/write denial: OK')
finally:
    if backend is not None:
        backend.close()
    if restricted:
        kernel.CloseHandle(restricted)
    if original:
        kernel.CloseHandle(original)
    if admins:
        kernel.LocalFree(admins)
    if created:
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, PATH, winreg.KEY_WOW64_64KEY, 0)
