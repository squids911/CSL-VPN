"""Experimental Windows named-pipe transport, restricted to SYSTEM and admins.

This exposes ONLY a health query, not the client's profiles or tunnel controls.
The pipe is not installed by Setup while the service remains experimental.
"""
from __future__ import annotations

import ctypes as c
import json
import threading
import time
from ctypes import wintypes as w

from .service_protocol import MAX_MESSAGE, PROTOCOL_VERSION, response_for

PIPE_NAME = r"\\.\pipe\CSL-VPN-Service-v1"
# Protected DACL; no inherited permissions. Ordinary/non-elevated users cannot
# talk to the LocalSystem process. FILE_FLAG_FIRST_PIPE_INSTANCE prevents a
# different process from squatting on the name before the service starts.
PIPE_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"


class SecurityAttributes(c.Structure):
    _fields_ = [("length", w.DWORD), ("descriptor", c.c_void_p), ("inherit", w.BOOL)]


def _win():
    if not hasattr(c, "WinDLL"):
        raise RuntimeError("Windows named pipes are only available on Windows")
    kernel = c.WinDLL("kernel32", use_last_error=True)
    advapi = c.WinDLL("advapi32", use_last_error=True)
    kernel.CreateNamedPipeW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD, w.DWORD,
                                      w.DWORD, w.DWORD, c.POINTER(SecurityAttributes)]
    kernel.CreateNamedPipeW.restype = w.HANDLE
    kernel.ConnectNamedPipe.argtypes = [w.HANDLE, c.c_void_p]
    kernel.ConnectNamedPipe.restype = w.BOOL
    kernel.DisconnectNamedPipe.argtypes = [w.HANDLE]
    kernel.DisconnectNamedPipe.restype = w.BOOL
    kernel.ReadFile.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
    kernel.ReadFile.restype = w.BOOL
    kernel.WriteFile.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
    kernel.WriteFile.restype = w.BOOL
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    kernel.LocalFree.argtypes = [c.c_void_p]
    kernel.LocalFree.restype = c.c_void_p
    kernel.CallNamedPipeW.argtypes = [w.LPCWSTR, c.c_void_p, w.DWORD, c.c_void_p, w.DWORD,
                                    c.POINTER(w.DWORD), w.DWORD]
    kernel.CallNamedPipeW.restype = w.BOOL
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        w.LPCWSTR, w.DWORD, c.POINTER(c.c_void_p), c.POINTER(w.DWORD)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
    return kernel, advapi


def run_pipe(stop: threading.Event) -> None:
    """Serve serial health queries until stopped; no unbounded blocking calls."""
    kernel, advapi = _win()
    descriptor = c.c_void_p()
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        PIPE_SDDL, 1, c.byref(descriptor), None
    ):
        raise OSError(c.get_last_error(), "cannot create pipe security descriptor")
    try:
        sa = SecurityAttributes(c.sizeof(SecurityAttributes), descriptor, False)
        # DUPLEX | FIRST_PIPE_INSTANCE, MESSAGE | READMODE_MESSAGE | NOWAIT |
        # REJECT_REMOTE_CLIENTS. One instance with small bounded messages.
        handle = kernel.CreateNamedPipeW(PIPE_NAME, 0x3 | 0x80000, 0x4 | 0x2 | 0x1 | 0x8,
                                         1, MAX_MESSAGE, MAX_MESSAGE, 0, c.byref(sa))
    finally:
        kernel.LocalFree(descriptor)
    if handle == c.c_void_p(-1).value:
        raise OSError(c.get_last_error(), "cannot create restricted named pipe")
    try:
        while not stop.is_set():
            connected = kernel.ConnectNamedPipe(handle, None)
            error = 0 if connected else c.get_last_error()
            if not connected and error == 536:  # ERROR_PIPE_LISTENING
                stop.wait(0.05)
                continue
            if not connected and error != 535:  # ERROR_PIPE_CONNECTED
                if error == 232:  # client disconnected before ConnectNamedPipe
                    kernel.DisconnectNamedPipe(handle)
                    continue
                raise OSError(error, "named pipe connection failed")
            try:
                _serve_one(kernel, handle, stop)
            finally:
                kernel.DisconnectNamedPipe(handle)
    finally:
        kernel.CloseHandle(handle)


def _serve_one(kernel, handle, stop: threading.Event) -> None:
    buffer = c.create_string_buffer(MAX_MESSAGE)
    read = w.DWORD()
    deadline = time.monotonic() + 3.0
    while not stop.is_set() and time.monotonic() < deadline:
        ok = kernel.ReadFile(handle, buffer, MAX_MESSAGE, c.byref(read), None)
        error = 0 if ok else c.get_last_error()
        if not ok and error in (232, 536):  # no request yet
            stop.wait(0.05)
            continue
        if not ok and error in (109, 233):  # client closed
            return
        if not ok and error != 234:  # ERROR_MORE_DATA means oversized message
            raise OSError(error, "pipe read failed")
        response = response_for(buffer.raw[:read.value] if ok else b"")
        written = w.DWORD()
        out = c.create_string_buffer(response)
        if not kernel.WriteFile(handle, out, len(response), c.byref(written), None):
            if c.get_last_error() in (109, 232, 233):
                return
            raise OSError(c.get_last_error(), "pipe write failed")
        # Give the client time to consume the message before DisconnectNamedPipe;
        # do not use FlushFileBuffers (it can wait forever on an unresponsive client).
        until = time.monotonic() + 1.0
        while not stop.is_set() and time.monotonic() < until:
            if not kernel.ReadFile(handle, buffer, MAX_MESSAGE, c.byref(read), None):
                if c.get_last_error() in (109, 233):
                    break
            stop.wait(0.02)
        return


def query_status() -> dict:
    """Query from an elevated local GUI; callers must invoke outside the UI thread."""
    kernel, _ = _win()
    request = json.dumps({"version": PROTOCOL_VERSION, "method": "status"}).encode("utf-8")
    out = c.create_string_buffer(MAX_MESSAGE)
    result_size = w.DWORD()
    if not kernel.CallNamedPipeW(PIPE_NAME, c.c_char_p(request), len(request), out,
                                 MAX_MESSAGE, c.byref(result_size), 1000):
        raise OSError(c.get_last_error(), "service unavailable or access denied")
    result = json.loads(out.raw[:result_size.value].decode("utf-8"))
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise ValueError("unexpected service response")
    return result
