"""Run as an elevated user on Windows while experimental SCM service is running."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from cslvpn_client.service_pipe import (query_status, query_application_snapshot,
                                           get_service_preferences, set_service_preferences)

for attempt in range(60):
    try:
        status = query_status()
        break
    except OSError:
        if attempt == 59:
            raise
        time.sleep(0.2)
assert status == {"ok": True, "version": 1, "service": "running", "capabilities": ["status", "app_snapshot", "get_preferences", "set_preferences"]}
print("Authenticated local health channel: OK")
snapshot = query_application_snapshot()
assert snapshot["total_networks"] == 1 and snapshot["networks"][0]["slug"] == "test"
assert "fake-service-secret" not in str(snapshot)
print("Read-only application state is available and excludes secrets: OK")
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
    if not advapi.ImpersonateLoggedOnUser(restricted):
        raise OSError(c.get_last_error(), "ImpersonateLoggedOnUser")
    try:
        try:
            query_status()
        except OSError as exc:
            if exc.errno != 5:
                raise AssertionError(f"Expected access denied, got {exc.errno}") from exc
        else:
            raise AssertionError("Restricted non-admin token could access the service pipe")
        import winreg
        from cslvpn_client.service_preferences import REG_PATH
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, REG_PATH, 0,
                                winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY):
                raise AssertionError("Restricted token could modify service preferences")
        except PermissionError:
            pass
    finally:
        if not advapi.RevertToSelf():
            raise OSError(c.get_last_error(), "RevertToSelf")
    print("Non-admin token denied by pipe DACL: OK")
finally:
    if restricted:
        kernel.CloseHandle(restricted)
    if original:
        kernel.CloseHandle(original)
    if admins:
        kernel.LocalFree(admins)
