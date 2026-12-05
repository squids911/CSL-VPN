"""Run as an elevated user on Windows while experimental SCM service is running."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from cslvpn_client.service_pipe import (query_status, query_application_snapshot,
                                           get_service_preferences, set_service_preferences,
                                           get_service_app_settings, get_service_server,
                                           set_service_server, set_service_app_settings,
                                           remove_service_inactive_network)

for attempt in range(60):
    try:
        status = query_status()
        break
    except OSError:
        if attempt == 59:
            raise
        time.sleep(0.2)
isolated_core = "--core-only" in sys.argv
managed_core = isolated_core or "--managed-only" in sys.argv
capabilities = (["status", "app_snapshot", "get_app_settings", "set_app_settings", "set_network_auto_connect",
                 "start_discovery", "discovery_status", "get_server", "set_server", "set_network_office",
                 "set_network_protocol", "remove_inactive_network", "start_enrollment", "enrollment_status", "enrollment_recovery",
                 "acknowledge_saved_enrollment"]
                if managed_core else ["status", "app_snapshot", "get_preferences", "set_preferences"])
assert status == {"ok": True, "version": 1, "service": "running", "capabilities": capabilities}
print("Authenticated local health channel: OK")
snapshot = query_application_snapshot()
assert snapshot["total_networks"] == 1 and snapshot["networks"][0]["slug"] == "test"
assert "fake-service-secret" not in str(snapshot)
print("Read-only application state is available and excludes secrets: OK")
if managed_core:
    assert set(get_service_app_settings()) == {"auto_connect", "auto_reconnect"}
    old_server = get_service_server()
    try:
        set_service_server('https://example.invalid')
    except ValueError:
        pass
    else:
        raise AssertionError('Registered profile allowed changing server')
    assert get_service_server() == old_server
else:
    prefs = get_service_preferences()
    assert prefs["minimize_to_tray"] is False, "Legacy preference was not migrated or preserved"
    if len(sys.argv) > 1 and sys.argv[1] == "2":
        assert prefs["notifications"] is False, "Preference did not survive service restart"
    else:
        assert prefs["notifications"] is True
        assert set_service_preferences({"notifications": False})["notifications"] is False
    print("Legacy preferences migrated and persisted; authenticated updates: OK")

# Disable the Administrators SID in an impersonation token and verify that the
# actual pipe rejects it. This tests the applied DACL, not just the SDDL string.
import ctypes as c
from ctypes import wintypes as w

advapi = c.WinDLL("advapi32", use_last_error=True)
kernel = c.WinDLL("kernel32", use_last_error=True)
H = w.HANDLE
D = w.DWORD
class SidAndAttributes(c.Structure):
    _fields_ = [("sid", c.c_void_p), ("attributes", D)]

kernel.GetCurrentProcess.restype = H
kernel.CloseHandle.argtypes = [H]
kernel.LocalFree.argtypes = [c.c_void_p]
advapi.OpenProcessToken.argtypes = [H, D, c.POINTER(H)]
advapi.OpenProcessToken.restype = w.BOOL
advapi.ConvertStringSidToSidW.argtypes = [w.LPCWSTR, c.POINTER(c.c_void_p)]
advapi.ConvertStringSidToSidW.restype = w.BOOL
advapi.CreateRestrictedToken.argtypes = [H, D, D, c.POINTER(SidAndAttributes), D,
                                        c.c_void_p, D, c.c_void_p, c.POINTER(H)]
advapi.CreateRestrictedToken.restype = w.BOOL
advapi.ImpersonateLoggedOnUser.argtypes = [H]
advapi.ImpersonateLoggedOnUser.restype = w.BOOL
advapi.RevertToSelf.restype = w.BOOL
advapi.CheckTokenMembership.argtypes = [H, c.c_void_p, c.POINTER(w.BOOL)]
advapi.CheckTokenMembership.restype = w.BOOL
original, restricted, admins = H(), H(), c.c_void_p()
try:
    if isolated_core:
        # Real standard account, not a filtered administrative token. The
        # latter is useful for negative tests but can differ from a real login.
        import os
        name, password = os.environ.get('CSLVPN_CI_USER'), os.environ.get('CSLVPN_CI_PASSWORD')
        if not name or not password:
            raise RuntimeError('CI standard-account credentials are missing')
        advapi.LogonUserW.argtypes = [w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, D, D, c.POINTER(H)]
        advapi.LogonUserW.restype = w.BOOL
        if not advapi.LogonUserW(name, '.', password, 2, 0, c.byref(restricted)):
            raise OSError(c.get_last_error(), 'CI standard-account login')
        del password
        # Check a duplicated impersonation token while still elevated; the
        # test user cannot necessarily reopen its token under impersonation.
        advapi.DuplicateToken.argtypes = [H, D, c.POINTER(H)]
        advapi.DuplicateToken.restype = w.BOOL
        identity, admin_sid, is_admin = H(), c.c_void_p(), w.BOOL()
        try:
            if not advapi.DuplicateToken(restricted, 2, c.byref(identity)):
                raise OSError(c.get_last_error(), 'CI duplicate identity')
            if not advapi.ConvertStringSidToSidW('S-1-5-32-544', c.byref(admin_sid)):
                raise OSError(c.get_last_error(), 'CI admin SID conversion')
            if not advapi.CheckTokenMembership(identity, admin_sid, c.byref(is_admin)):
                raise OSError(c.get_last_error(), 'CI standard-account group membership')
            assert not is_admin.value, 'CI test account unexpectedly has administrative rights'
        finally:
            if admin_sid:
                kernel.LocalFree(admin_sid)
            if identity:
                kernel.CloseHandle(identity)
    else:
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0002 | 0x0008, c.byref(original)):
            raise OSError(c.get_last_error(), "OpenProcessToken")
        if not advapi.ConvertStringSidToSidW("S-1-5-32-544", c.byref(admins)):
            raise OSError(c.get_last_error(), "ConvertStringSidToSidW")
        disabled = SidAndAttributes(admins, 0)
        if not advapi.CreateRestrictedToken(original, 1, 1, c.byref(disabled), 0, None, 0, None,
                                             c.byref(restricted)):
            raise OSError(c.get_last_error(), "CreateRestrictedToken")
    if not advapi.ImpersonateLoggedOnUser(restricted):
        raise OSError(c.get_last_error(), "ImpersonateLoggedOnUser")
    try:
        if isolated_core:
            limited = query_status()
            assert limited['capabilities'] == ['status', 'app_snapshot']
            limited_snapshot = query_application_snapshot()
            assert limited_snapshot['networks'][0]['slug'] == 'test'
            assert 'fake-service-secret' not in str(limited_snapshot)
            try:
                set_service_app_settings({'auto_connect': False})
            except ValueError:
                pass
            else:
                raise AssertionError('Restricted token changed service settings')
            # A standard account must not be able to create a SYSTEM-owned
            # pipe even when it controls the requested security descriptor.
            import threading
            import uuid
            from cslvpn_client import service_pipe
            previous_name = service_pipe.PIPE_NAME
            service_pipe.PIPE_NAME = r'\\.\pipe\CSL-VPN-CI-Spoof-' + uuid.uuid4().hex
            stopped = threading.Event()
            stopped.set()
            try:
                try:
                    service_pipe.run_pipe(stopped, local_readers=True)
                except OSError as exc:
                    if exc.errno not in (5, 1307, 1314):
                        raise
                else:
                    raise AssertionError('Standard user created SYSTEM-owned pipe')
            finally:
                service_pipe.PIPE_NAME = previous_name
            try:
                remove_service_inactive_network('test')
            except ValueError:
                pass
            else:
                raise AssertionError('Standard user removed a network')
        else:
            try:
                query_status()
            except OSError as exc:
                if exc.errno != 5:
                    raise AssertionError(f"Expected access denied, got {exc.errno}") from exc
            else:
                raise AssertionError("Restricted non-admin token could access the default service pipe")
        import winreg
        from cslvpn_client.service_preferences import REG_PATH
        paths = ([r"SOFTWARE\CSL\VPN-Service\CoreCIOnly",
                  r"SOFTWARE\CSL\VPN-Service\EnrollmentCoreCIOnly"] if isolated_core else
                 ([r"SOFTWARE\CSL\VPN-Service\Profile", r"SOFTWARE\CSL\VPN-Service\Enrollment"]
                  if managed_core else [REG_PATH]))
        for key_path in paths:
            for permission in (winreg.KEY_QUERY_VALUE, winreg.KEY_SET_VALUE):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0,
                                        permission | winreg.KEY_WOW64_64KEY):
                        raise AssertionError("Restricted token could access service registry data")
                except PermissionError:
                    pass
    finally:
        if not advapi.RevertToSelf():
            raise OSError(c.get_last_error(), "RevertToSelf")
    print("Real standard user read-only in isolated core; protected keys and writes denied: OK" if isolated_core
          else "Non-admin token denied by default pipe DACL: OK")
finally:
    if restricted:
        kernel.CloseHandle(restricted)
    if original:
        kernel.CloseHandle(original)
    if admins:
        kernel.LocalFree(admins)
