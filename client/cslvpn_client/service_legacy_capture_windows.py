"""Inactive Windows-only snapshot capture prototype. Not used by Setup.

This is NOT source authentication or complete secure path traversal. Callers
must independently trust/verify all ancestors and establish the intended source
and server/network identities. In particular, write sharing checks do not
prove that data was not already changed, nor exclude prior writable mappings.
Never use this function alone to authorize privileged migration.
"""
from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path

from .service_app import MAX_STATE_BYTES
from .service_wireguard_windows import _api, _INVALID_HANDLE


class _FileInfo(c.Structure):
    _fields_ = [('attributes', w.DWORD), ('creation', w.FILETIME),
                ('access', w.FILETIME), ('write', w.FILETIME),
                ('volume', w.DWORD), ('size_high', w.DWORD), ('size_low', w.DWORD),
                ('links', w.DWORD), ('index_high', w.DWORD), ('index_low', w.DWORD)]


def _inspect(k, handle, *, directory):
    if k.GetFileType(handle) != 1:  # FILE_TYPE_DISK
        raise PermissionError('unsupported capture object')
    info = _FileInfo()
    if not k.GetFileInformationByHandle(handle, c.byref(info)):
        raise OSError('cannot inspect capture object')
    if (bool(info.attributes & 0x10) != directory or info.attributes & 0x400
            or (not directory and info.links != 1)):
        raise PermissionError('unsafe capture object')
    return info


@contextmanager
def capture_legacy_bytes(directory):
    """Hold directory and file handles while yielding one bounded byte copy.

    Only the literal name client.json is opened. Reparse points at either
    opened component and multi-link files are rejected. Existing conflicting
    write/delete handles cause failure. A handle lock is not a provenance or
    full ancestor traversal guarantee. This function never repairs ACLs or
    writes to the source. Errors deliberately contain no path or data.
    """
    directory = Path(directory)
    if not directory.is_absolute():
        raise ValueError('capture directory must be absolute')
    k, _ = _api()
    k.GetFileType.argtypes = [w.HANDLE]; k.GetFileType.restype = w.DWORD
    k.GetFileInformationByHandle.argtypes = [w.HANDLE, c.POINTER(_FileInfo)]
    k.GetFileInformationByHandle.restype = w.BOOL
    k.ReadFile.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
    k.ReadFile.restype = w.BOOL
    # No sharing for write/delete; no-follow on the final opened component.
    parent = k.CreateFileW(str(directory), 0x80, 1, None, 3, 0x02200000, None)
    if parent == _INVALID_HANDLE:
        raise OSError('cannot open legacy directory for capture')
    try:
        _inspect(k, parent, directory=True)
        child = k.CreateFileW(str(directory / 'client.json'), 0x80000000, 1, None, 3, 0x00200000, None)
        if child == _INVALID_HANDLE:
            raise OSError('cannot open legacy profile for capture')
        try:
            info = _inspect(k, child, directory=False)
            size = (int(info.size_high) << 32) | int(info.size_low)
            if size > MAX_STATE_BYTES:
                raise ValueError('legacy profile too large')
            chunks, remaining = [], size
            while remaining:
                n = min(remaining, 65536)
                buf, done = c.create_string_buffer(n), w.DWORD()
                if not k.ReadFile(child, buf, n, c.byref(done), None) or not 0 < done.value <= n:
                    raise OSError('cannot read complete legacy profile')
                chunks.append(buf.raw[:done.value])
                remaining -= done.value
            # Fail if the initial size was stale. Mapped writes remain a
            # separate unresolved threat and are not ruled out by this check.
            extra, done = c.create_string_buffer(1), w.DWORD()
            if not k.ReadFile(child, extra, 1, c.byref(done), None) or done.value:
                raise OSError('legacy profile changed during capture')
            yield b''.join(chunks)
        finally:
            k.CloseHandle(child)
    finally:
        k.CloseHandle(parent)
