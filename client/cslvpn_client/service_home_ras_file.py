"""Experimental exclusive HOME journal file under the Windows SYSTEM profile.

No service installs or callers are wired here. Files and directories are never
removed automatically, including on failures. A new test ID is single-use:
existing names are rejected, not repaired or reopened. Recovery and automated
cleanup after a crash are intentionally not implemented.
"""
from __future__ import annotations

import ctypes as c
from ctypes import wintypes as w
from pathlib import Path

from .service_home_ras_plan import make_plan
from .service_ras_journal import _decode
from .service_setup_windows import _safe_object
from .service_wireguard_windows import (
    _api, _descriptor, _SecurityAttributes, _INVALID_HANDLE, _DIRECTORY_SDDL, _FILE_SDDL,
)


def _io_api(k):
    k.GetFileSizeEx.argtypes = [w.HANDLE, c.POINTER(c.c_int64)]
    k.GetFileSizeEx.restype = w.BOOL
    k.SetFilePointerEx.argtypes = [w.HANDLE, c.c_int64, c.POINTER(c.c_int64), w.DWORD]
    k.SetFilePointerEx.restype = w.BOOL
    k.ReadFile.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
    k.ReadFile.restype = w.BOOL
    k.WriteFile.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
    k.WriteFile.restype = w.BOOL
    k.SetEndOfFile.argtypes = [w.HANDLE]
    k.SetEndOfFile.restype = w.BOOL
    k.FlushFileBuffers.argtypes = [w.HANDLE]
    k.FlushFileBuffers.restype = w.BOOL


def _system_profile(k):
    buf = c.create_unicode_buffer(32768)
    count = k.GetSystemDirectoryW(buf, len(buf))
    if not count or count >= len(buf):
        raise OSError(c.get_last_error(), 'cannot find Windows system directory')
    return Path(buf.value) / 'config' / 'systemprofile'


def _new_directory(k, a, path, *, may_exist):
    descriptor = _descriptor(k, a, _DIRECTORY_SDDL)
    try:
        attrs = _SecurityAttributes(c.sizeof(_SecurityAttributes), descriptor, False)
        made = bool(k.CreateDirectoryW(str(path), c.byref(attrs)))
        error = 0 if made else c.get_last_error()
    finally:
        k.LocalFree(descriptor)
    if not made and not (may_exist and error == 183):
        raise OSError(error, 'HOME journal directory not created')
    # A pre-existing object is inspected, never repaired or assigned new ACLs.
    _safe_object(path, directory=True)


class WindowsHomeRasFilePlatform:
    """Create a fresh test directory and file; no paths or names from the user."""
    def create_only(self, test_id):
        if test_id is None:
            raise ValueError('explicit HOME test identity required')
        plan = make_plan(test_id)
        k, a = _api()
        _io_api(k)
        system = _system_profile(k)
        _safe_object(system, directory=True)
        parent = system / 'CSL-VPN-Home-RAS'
        _new_directory(k, a, parent, may_exist=True)
        directory = parent / plan.test_id
        # Atomic CreateDirectoryW: never reuse a pre-existing test identity.
        _new_directory(k, a, directory, may_exist=False)
        path = directory / 'ownership.bin'
        descriptor = _descriptor(k, a, _FILE_SDDL)
        try:
            attrs = _SecurityAttributes(c.sizeof(_SecurityAttributes), descriptor, False)
            # GENERIC_READ|GENERIC_WRITE|READ_CONTROL, FILE_SHARE_READ only,
            # CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL.
            handle = k.CreateFileW(str(path), 0xC0020000, 1, c.byref(attrs), 1, 0x00200080, None)
            error = c.get_last_error() if handle == _INVALID_HANDLE else 0
        finally:
            k.LocalFree(descriptor)
        if handle == _INVALID_HANDLE:
            raise OSError(error, 'HOME journal file not created')
        try:
            _safe_object(path, directory=False)
            backend = _FileJournalBackend(k, handle)
            if backend.read() is not None:
                raise RuntimeError('new HOME journal file was not empty')
            return backend
        except BaseException:
            k.CloseHandle(handle)
            raise


class _FileJournalBackend:
    """Bounded, write-through-by-flush file; failure means unknown outcome."""
    def __init__(self, kernel, handle):
        self._k, self._handle = kernel, handle
        self._close_failed = False

    def _require_open(self):
        if self._handle is None or self._close_failed:
            raise RuntimeError('HOME journal file is closed or close is uncertain')

    def _seek_start(self):
        self._require_open()
        if not self._k.SetFilePointerEx(self._handle, 0, None, 0):
            raise OSError(c.get_last_error(), 'cannot seek HOME journal')

    def read(self):
        self._require_open()
        size = c.c_int64()
        if not self._k.GetFileSizeEx(self._handle, c.byref(size)):
            raise OSError(c.get_last_error(), 'cannot inspect HOME journal size')
        if size.value == 0:
            return None
        if size.value < 0 or size.value > 4096:
            raise ValueError('invalid HOME journal size')
        self._seek_start()
        buf = c.create_string_buffer(size.value)
        read = w.DWORD()
        if not self._k.ReadFile(self._handle, buf, size.value, c.byref(read), None) or read.value != size.value:
            raise OSError(c.get_last_error(), 'cannot read complete HOME journal')
        raw = buf.raw
        _decode(raw)
        return raw

    def write_durable(self, raw):
        _decode(raw)
        self._seek_start()
        buf = c.create_string_buffer(raw, len(raw))
        written = w.DWORD()
        if not self._k.WriteFile(self._handle, buf, len(raw), c.byref(written), None) or written.value != len(raw):
            raise OSError(c.get_last_error(), 'cannot write complete HOME journal')
        if not self._k.SetEndOfFile(self._handle):
            raise OSError(c.get_last_error(), 'cannot truncate HOME journal')
        if not self._k.FlushFileBuffers(self._handle):
            raise OSError(c.get_last_error(), 'cannot flush HOME journal')

    def close(self):
        if self._close_failed:
            raise RuntimeError('HOME journal close is uncertain')
        if self._handle is not None:
            try:
                if not self._k.CloseHandle(self._handle):
                    raise OSError(c.get_last_error(), 'cannot close HOME journal')
            except BaseException:
                # The result is uncertain; never retry on a handle that might
                # have been closed and subsequently reused by the OS.
                self._close_failed = True
                raise
            self._handle = None
