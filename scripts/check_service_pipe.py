"""Run as an elevated user on Windows while experimental SCM service is running."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from cslvpn_client.service_pipe import (query_status, query_application_snapshot,
                                           get_service_preferences, set_service_preferences,
                                           get_service_app_settings, get_service_server,
                                           set_service_server, set_service_app_settings)

for attempt in range(60):
    try:
        status = query_status()
        break
    except OSError:
        if attempt == 59:
            raise
        time.sleep(0.2)
isolated_core = "--core-only" in sys.argv
capabilities = (["status", "app_snapshot", "get_app_settings", "set_app_settings", "set_network_auto_connect",
                 "start_discovery", "discovery_status", "get_server", "set_server", "set_network_office",
                 "set_network_protocol", "start_enrollment", "enrollment_status", "enrollment_recovery",
                 "acknowledge_saved_enrollment"]
                if isolated_core else ["status", "app_snapshot", "get_preferences", "set_preferences"])
assert status == {"ok": True, "version": 1, "service": "running", "capabilities": capabilities}
print("Authenticated local health channel: OK")
snapshot = query_application_snapshot()
assert snapshot["total_networks"] == 1 and snapshot["networks"][0]["slug"] == "test"
assert "fake-service-secret" not in str(snapshot)
print("Read-only application state is available and excludes secrets: OK")
if isolated_core:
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
if isolated_core:
    from cslvpn_client.service_pipe import _win, PIPE_NAME
    k, a = _win()
    for _ in range(50):
        handle = k.CreateFileW(PIPE_NAME, 0x20000, 0, None, 3, 0, None)  # READ_CONTROL
        if handle != c.c_void_p(-1).value or c.get_last_error() != 231:
            break
        k.WaitNamedPipeW(PIPE_NAME, 100)
    if handle == c.c_void_p(-1).value:
        print('Pipe ACL diagnostic open error', c.get_last_error())
    else:
        descriptor, dacl, text = c.c_void_p(), c.c_void_p(), w.LPWSTR()
        a.GetSecurityInfo.argtypes = [H, D, D, c.c_void_p, c.c_void_p, c.POINTER(c.c_void_p), c.c_void_p, c.POINTER(c.c_void_p)]
        a.GetSecurityInfo.restype = D
        a.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [c.c_void_p, D, D, c.POINTER(w.LPWSTR), c.POINTER(D)]
        a.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = w.BOOL
        err = a.GetSecurityInfo(handle, 6, 4, None, None, c.byref(dacl), None, c.byref(descriptor))
        if err:
            print('Pipe ACL diagnostic error', err)
        elif a.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, 4, c.byref(text), None):
            print('Pipe actual DACL:', text.value)
            k.LocalFree(c.cast(text, c.c_void_p))
        if descriptor:
            k.LocalFree(descriptor)
        k.CloseHandle(handle)
        time.sleep(.15)
original, restricted, admins = H(), H(), c.c_void_p()
try:
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0002 | 0x0008, c.byref(original)):
        raise OSError(c.get_last_error(), "OpenProcessToken")
    if not advapi.ConvertStringSidToSidW("S-1-5-32-544", c.byref(admins)):
        raise OSError(c.get_last_error(), "ConvertStringSidToSidW")
    disabled = SidAndAttributes(admins, 0)
    if not advapi.CreateRestrictedToken(original, 1, 1, c.byref(disabled), 0, None, 0, None,
                                         c.byref(restricted)):
        raise OSError(c.get_last_error(), "CreateRestrictedToken")
    if isolated_core:
        advapi.IsTokenRestricted.argtypes = [H]
        advapi.IsTokenRestricted.restype = w.BOOL
        print('Token has restricting SIDs:', bool(advapi.IsTokenRestricted(restricted)))
        advapi.DuplicateToken.argtypes = [H, D, c.POINTER(H)]
        advapi.DuplicateToken.restype = w.BOOL
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [w.LPCWSTR, D, c.POINTER(c.c_void_p), c.POINTER(D)]
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
        class GenericMapping(c.Structure):
            _fields_ = [(x, D) for x in ('read', 'write', 'execute', 'all')]
        advapi.AccessCheck.argtypes = [c.c_void_p, H, D, c.POINTER(GenericMapping), c.c_void_p, c.POINTER(D), c.POINTER(D), c.POINTER(w.BOOL)]
        advapi.AccessCheck.restype = w.BOOL
        token, sd = H(), c.c_void_p()
        if not advapi.DuplicateToken(restricted, 2, c.byref(token)):
            raise OSError(c.get_last_error(), 'DuplicateToken')
        try:
            acl = 'O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100103;;;AU)'
            if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(acl, 1, c.byref(sd), None):
                raise OSError(c.get_last_error(), 'diagnostic descriptor')
            mapping = GenericMapping(0x120089, 0x120116, 0x1200a0, 0x1f01ff)
            privilege = c.create_string_buffer(4096)
            size, granted, allowed = D(len(privilege)), D(), w.BOOL()
            if not advapi.AccessCheck(sd, token, 0x100103, c.byref(mapping), privilege,
                                      c.byref(size), c.byref(granted), c.byref(allowed)):
                print('Synthetic AccessCheck API error:', c.get_last_error())
            else:
                print('Synthetic AccessCheck:', bool(allowed.value), hex(granted.value))
        finally:
            if sd:
                kernel.LocalFree(sd)
            kernel.CloseHandle(token)
    if not advapi.ImpersonateLoggedOnUser(restricted):
        raise OSError(c.get_last_error(), "ImpersonateLoggedOnUser")
    try:
        if isolated_core:
            for text, label in [('S-1-5-11', 'authenticated'), ('S-1-1-0', 'everyone'),
                                ('S-1-5-32-545', 'users'), ('S-1-5-4', 'interactive')]:
                sid, present = c.c_void_p(), w.BOOL()
                if not advapi.ConvertStringSidToSidW(text, c.byref(sid)):
                    raise OSError(c.get_last_error(), 'test SID conversion')
                try:
                    if not advapi.CheckTokenMembership(None, sid, c.byref(present)):
                        raise OSError(c.get_last_error(), 'test group membership')
                    print('Restricted token group', label, bool(present.value))
                finally:
                    kernel.LocalFree(sid)
            from cslvpn_client.service_pipe import _win, PIPE_NAME
            k, _ = _win()
            for access in (1, 2, 0x100, 0x100000, 0x100103):
                h = k.CreateFileW(PIPE_NAME, access, 0, None, 3, 0, None)
                if h == c.c_void_p(-1).value:
                    print('Restricted pipe open', hex(access), 'error', c.get_last_error())
                else:
                    print('Restricted pipe open', hex(access), 'success')
                    k.CloseHandle(h)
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
                  r"SOFTWARE\CSL\VPN-Service\EnrollmentCoreCIOnly"] if isolated_core else [REG_PATH])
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
    print("Non-admin token read-only in isolated core; protected keys and writes denied: OK" if isolated_core
          else "Non-admin token denied by default pipe DACL: OK")
finally:
    if restricted:
        kernel.CloseHandle(restricted)
    if original:
        kernel.CloseHandle(original)
    if admins:
        kernel.LocalFree(admins)
