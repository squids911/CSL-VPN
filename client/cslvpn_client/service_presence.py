"""Determine whether Windows owns the application through its SCM service.

A query error is not evidence that the service is absent. Callers must fail
closed rather than falling back to a local core on access errors.
"""
from __future__ import annotations

import ctypes as c
from ctypes import wintypes as w

from .service_host import SERVICE_NAME


def service_registered() -> bool:
    if not hasattr(c, 'WinDLL'):
        raise RuntimeError('Windows SCM is not available')
    advapi = c.WinDLL('advapi32', use_last_error=True)
    advapi.OpenSCManagerW.argtypes = [w.LPCWSTR, w.LPCWSTR, w.DWORD]
    advapi.OpenSCManagerW.restype = w.HANDLE
    advapi.OpenServiceW.argtypes = [w.HANDLE, w.LPCWSTR, w.DWORD]
    advapi.OpenServiceW.restype = w.HANDLE
    advapi.CloseServiceHandle.argtypes = [w.HANDLE]
    advapi.CloseServiceHandle.restype = w.BOOL
    manager = advapi.OpenSCManagerW(None, None, 0x1)  # SC_MANAGER_CONNECT
    if not manager:
        raise OSError(c.get_last_error(), 'cannot query service manager')
    try:
        handle = advapi.OpenServiceW(manager, SERVICE_NAME, 0x4)  # SERVICE_QUERY_STATUS
        if not handle:
            error = c.get_last_error()
            if error == 1060:  # ERROR_SERVICE_DOES_NOT_EXIST
                return False
            raise OSError(error, 'cannot query CSL-VPN service')
        try:
            return True
        finally:
            advapi.CloseServiceHandle(handle)
    finally:
        advapi.CloseServiceHandle(manager)


def use_service_ui(is_windows: bool, explicit: bool, probe=service_registered) -> bool:
    if explicit:
        return True
    if not is_windows:
        return False
    try:
        return probe()
    except (OSError, RuntimeError):
        # Unable to prove absence: do not start an independent privileged core.
        return True
