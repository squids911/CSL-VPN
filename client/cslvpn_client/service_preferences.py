"""Machine-wide, non-secret GUI preferences owned by the experimental service.

The profile and tunnel configuration remain untouched. Only these two boolean
settings are exposed; the service persists them as one registry value.
"""
from __future__ import annotations

import json
import threading

DEFAULTS = {"notifications": True, "minimize_to_tray": True}
REG_PATH = r"SOFTWARE\CSL\VPN-Service\Preferences"
REG_VALUE = "PreferencesV1"


def validate(preferences: object, *, partial: bool = False) -> dict[str, bool]:
    if not isinstance(preferences, dict) or not preferences:
        raise ValueError("invalid preferences")
    if set(preferences) - set(DEFAULTS) or (not partial and set(preferences) != set(DEFAULTS)):
        raise ValueError("unknown or missing preference")
    if any(type(value) is not bool for value in preferences.values()):
        raise ValueError("preference must be boolean")
    return dict(preferences)


class Preferences:
    def __init__(self, backend, initial=None):
        self._backend = backend
        self._lock = threading.RLock()
        stored = backend.read()
        if stored is None:
            # One-time migration; durable write precedes exposing the settings.
            seed = initial() if callable(initial) else initial
            values = validate(seed) if seed is not None else dict(DEFAULTS)
            backend.write(values)
            self._values = values
        else:
            self._values = validate(stored)

    def get(self) -> dict[str, bool]:
        with self._lock:
            return dict(self._values)

    def update(self, changes: object) -> dict[str, bool]:
        checked = validate(changes, partial=True)
        with self._lock:
            updated = {**self._values, **checked}
            self._backend.write(updated)  # only publish after durable write succeeds
            self._values = updated
            return dict(updated)


def initial_preferences(state) -> dict[str, bool]:
    """Migrate only validated, non-secret UI flags from the old profile."""
    return {name: getattr(state, name) if type(getattr(state, name, None)) is bool else default
            for name, default in DEFAULTS.items()}


class WindowsRegistryBackend:
    """SYSTEM-owned registry key with protected DACL for SYSTEM/admins only."""
    def __init__(self, path=REG_PATH):
        import ctypes as c
        from ctypes import wintypes as w
        import winreg

        self._winreg = winreg
        rights = winreg.KEY_READ | winreg.KEY_WRITE | 0x00040000 | winreg.KEY_WOW64_64KEY
        self._key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, rights)
        advapi = c.WinDLL("advapi32", use_last_error=True)
        kernel = c.WinDLL("kernel32", use_last_error=True)
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            w.LPCWSTR, w.DWORD, c.POINTER(c.c_void_p), c.POINTER(w.DWORD)]
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
        advapi.GetSecurityDescriptorDacl.argtypes = [c.c_void_p, c.POINTER(w.BOOL),
                                                     c.POINTER(c.c_void_p), c.POINTER(w.BOOL)]
        advapi.GetSecurityDescriptorDacl.restype = w.BOOL
        advapi.SetSecurityInfo.argtypes = [w.HANDLE, w.DWORD, w.DWORD, c.c_void_p,
                                          c.c_void_p, c.c_void_p, c.c_void_p]
        advapi.SetSecurityInfo.restype = w.DWORD
        kernel.LocalFree.argtypes = [c.c_void_p]
        kernel.LocalFree.restype = c.c_void_p
        descriptor = c.c_void_p()
        try:
            if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                "D:P(A;;KA;;;SY)(A;;KA;;;BA)", 1, c.byref(descriptor), None
            ):
                raise OSError(c.get_last_error(), "registry security descriptor")
            present, defaulted, dacl = w.BOOL(), w.BOOL(), c.c_void_p()
            if not advapi.GetSecurityDescriptorDacl(descriptor, c.byref(present),
                                                    c.byref(dacl), c.byref(defaulted)) or not present:
                raise OSError(c.get_last_error(), "registry DACL")
            # SE_REGISTRY_KEY=4; protect DACL against inherited entries.
            err = advapi.SetSecurityInfo(int(self._key), 4, 0x80000004, None, None, dacl, None)
            if err:
                raise OSError(err, "cannot protect service preferences registry key")
        except Exception:
            self._key.Close()
            raise
        finally:
            if descriptor:
                kernel.LocalFree(descriptor)

    def read(self):
        try:
            value, kind = self._winreg.QueryValueEx(self._key, REG_VALUE)
        except FileNotFoundError:
            return None
        if kind != self._winreg.REG_SZ or not isinstance(value, str) or len(value) > 1024:
            raise ValueError("invalid persisted preferences")
        return json.loads(value)

    def write(self, preferences):
        encoded = json.dumps(validate(preferences), separators=(",", ":"))
        self._winreg.SetValueEx(self._key, REG_VALUE, 0, self._winreg.REG_SZ, encoded)

    def close(self):
        self._key.Close()
