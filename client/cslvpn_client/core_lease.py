"""Machine-wide Windows mutex for a single local/service core owner.

It coordinates versions of this client that use it. Old installations do not
honour this lock and must be stopped separately during installation/migration.
A squatted or inaccessible mutex fails closed, never granting another core.
"""
from __future__ import annotations

import ctypes as c
from ctypes import wintypes as w

MUTEX_NAME = r'Global\CSL-VPN-CoreOwner-v1'
# Authenticated users need SYNCHRONIZE | MUTEX_MODIFY_STATE, not WRITE_DAC.
SDDL = 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100001;;;AU)'


class CoreInUse(RuntimeError):
    pass


class SecurityAttributes(c.Structure):
    _fields_ = [('length', w.DWORD), ('descriptor', c.c_void_p), ('inherit', w.BOOL)]


class WindowsCoreLease:
    def __init__(self):
        if not hasattr(c, 'WinDLL'):
            raise RuntimeError('Windows mutex is not available')
        kernel = c.WinDLL('kernel32', use_last_error=True)
        advapi = c.WinDLL('advapi32', use_last_error=True)
        kernel.CreateMutexExW.argtypes = [c.POINTER(SecurityAttributes), w.LPCWSTR, w.DWORD, w.DWORD]
        kernel.CreateMutexExW.restype = w.HANDLE
        kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
        kernel.WaitForSingleObject.restype = w.DWORD
        kernel.ReleaseMutex.argtypes = [w.HANDLE]
        kernel.ReleaseMutex.restype = w.BOOL
        kernel.CloseHandle.argtypes = [w.HANDLE]
        kernel.CloseHandle.restype = w.BOOL
        kernel.LocalFree.argtypes = [c.c_void_p]
        kernel.LocalFree.restype = c.c_void_p
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            w.LPCWSTR, w.DWORD, c.POINTER(c.c_void_p), c.POINTER(w.DWORD)]
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
        descriptor = c.c_void_p()
        if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                SDDL, 1, c.byref(descriptor), None):
            raise OSError(c.get_last_error(), 'cannot create core owner descriptor')
        try:
            sa = SecurityAttributes(c.sizeof(SecurityAttributes), descriptor, False)
            handle = kernel.CreateMutexExW(c.byref(sa), MUTEX_NAME, 0, 0x00100001)
            error = c.get_last_error() if not handle else 0
        finally:
            kernel.LocalFree(descriptor)
        if not handle:
            raise OSError(error, 'cannot open core owner mutex')
        result = kernel.WaitForSingleObject(handle, 0)
        if result not in (0, 0x80):  # WAIT_OBJECT_0 or WAIT_ABANDONED
            error = c.get_last_error()
            kernel.CloseHandle(handle)
            if result == 258:
                raise CoreInUse('another CSL-VPN core is running')
            raise OSError(error, 'cannot acquire core owner mutex')
        self._kernel = kernel
        self._handle = handle

    def close(self):
        handle, self._handle = self._handle, None
        if handle:
            try:
                if not self._kernel.ReleaseMutex(handle):
                    raise OSError(c.get_last_error(), 'cannot release core owner mutex')
            finally:
                self._kernel.CloseHandle(handle)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()
