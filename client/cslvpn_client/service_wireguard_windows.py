"""Windows WireGuard tunnel adapter, not enabled by Setup.

Configurations are encrypted using the LocalSystem DPAPI identity and written
with an explicit protected ACL. A durable ownership journal is required by the
orchestrator before any of these operations. Never pass arbitrary paths/names.
"""
from __future__ import annotations

import ctypes as c
import os
import re
import subprocess
import time
from ctypes import wintypes as w
from pathlib import Path

from .service_tunnels import TemporaryTunnelError

_NAME = re.compile(r'cslv-[0-9a-f]{20}\Z')
_DIRECTORY_SDDL = 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
_FILE_SDDL = 'O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)'
_INVALID_HANDLE = c.c_void_p(-1).value


class _SecurityAttributes(c.Structure):
    _fields_ = [('length', w.DWORD), ('descriptor', c.c_void_p), ('inherit', w.BOOL)]


class _Blob(c.Structure):
    _fields_ = [('size', w.DWORD), ('data', c.POINTER(c.c_ubyte))]


class _FileAttributes(c.Structure):
    _fields_ = [('attributes', w.DWORD), ('reparse_tag', w.DWORD)]


class _ServiceConfig(c.Structure):
    _fields_ = [('type', w.DWORD), ('start', w.DWORD), ('error', w.DWORD),
                ('binary', w.LPWSTR), ('group', w.LPWSTR), ('tag', w.DWORD),
                ('dependencies', w.LPWSTR), ('account', w.LPWSTR), ('display', w.LPWSTR)]


class _ServiceStatus(c.Structure):
    _fields_ = [('type', w.DWORD), ('state', w.DWORD), ('accepted', w.DWORD),
                ('exitcode', w.DWORD), ('specific', w.DWORD), ('checkpoint', w.DWORD),
                ('wait_hint', w.DWORD)]


def _api():
    if not hasattr(c, 'WinDLL'):
        raise RuntimeError('WireGuard service adapter requires Windows')
    k, a = c.WinDLL('kernel32', use_last_error=True), c.WinDLL('advapi32', use_last_error=True)
    k.GetSystemDirectoryW.argtypes = [w.LPWSTR, w.UINT]; k.GetSystemDirectoryW.restype = w.UINT
    k.CreateDirectoryW.argtypes = [w.LPCWSTR, c.POINTER(_SecurityAttributes)]; k.CreateDirectoryW.restype = w.BOOL
    k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.POINTER(_SecurityAttributes), w.DWORD, w.DWORD, w.HANDLE]
    k.CreateFileW.restype = w.HANDLE
    k.GetFileInformationByHandleEx.argtypes = [w.HANDLE, w.DWORD, c.c_void_p, w.DWORD]
    k.GetFileInformationByHandleEx.restype = w.BOOL
    k.CloseHandle.argtypes = [w.HANDLE]; k.CloseHandle.restype = w.BOOL
    k.LocalFree.argtypes = [c.c_void_p]; k.LocalFree.restype = c.c_void_p
    a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [w.LPCWSTR, w.DWORD, c.POINTER(c.c_void_p), c.POINTER(w.DWORD)]
    a.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
    a.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [c.c_void_p, w.DWORD, w.DWORD, c.POINTER(w.LPWSTR), c.POINTER(w.DWORD)]
    a.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = w.BOOL
    a.GetSecurityInfo.argtypes = [w.HANDLE, w.DWORD, w.DWORD, c.POINTER(c.c_void_p), c.c_void_p,
                                  c.POINTER(c.c_void_p), c.c_void_p, c.POINTER(c.c_void_p)]
    a.GetSecurityInfo.restype = w.DWORD
    a.OpenSCManagerW.argtypes = [w.LPCWSTR, w.LPCWSTR, w.DWORD]; a.OpenSCManagerW.restype = w.HANDLE
    a.OpenServiceW.argtypes = [w.HANDLE, w.LPCWSTR, w.DWORD]; a.OpenServiceW.restype = w.HANDLE
    a.CloseServiceHandle.argtypes = [w.HANDLE]; a.CloseServiceHandle.restype = w.BOOL
    a.QueryServiceConfigW.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD)]; a.QueryServiceConfigW.restype = w.BOOL
    a.QueryServiceStatus.argtypes = [w.HANDLE, c.POINTER(_ServiceStatus)]; a.QueryServiceStatus.restype = w.BOOL
    a.CreateServiceW.argtypes = [w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD,
        w.DWORD, w.LPCWSTR, w.LPCWSTR, c.c_void_p, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR]
    a.CreateServiceW.restype = w.HANDLE
    a.ChangeServiceConfig2W.argtypes = [w.HANDLE, w.DWORD, c.c_void_p]; a.ChangeServiceConfig2W.restype = w.BOOL
    a.StartServiceW.argtypes = [w.HANDLE, w.DWORD, c.c_void_p]; a.StartServiceW.restype = w.BOOL
    a.ControlService.argtypes = [w.HANDLE, w.DWORD, c.POINTER(_ServiceStatus)]; a.ControlService.restype = w.BOOL
    a.DeleteService.argtypes = [w.HANDLE]; a.DeleteService.restype = w.BOOL
    return k, a


def _descriptor(k, a, text):
    result = c.c_void_p()
    if not a.ConvertStringSecurityDescriptorToSecurityDescriptorW(text, 1, c.byref(result), None):
        raise OSError(c.get_last_error(), 'security descriptor unavailable')
    return result


def _check_name(name):
    if type(name) is not str or not _NAME.fullmatch(name):
        raise ValueError('invalid tunnel name')
    return name


def _encrypt(name, text):
    """Match WireGuard conf/dpapi: description is tunnel name, no entropy."""
    k, _ = _api()
    crypt = c.WinDLL('crypt32', use_last_error=True)
    crypt.CryptProtectData.argtypes = [c.POINTER(_Blob), w.LPCWSTR, c.c_void_p, c.c_void_p,
                                      c.c_void_p, w.DWORD, c.POINTER(_Blob)]
    crypt.CryptProtectData.restype = w.BOOL
    raw = bytearray(text.encode('utf-8'))
    data = (c.c_ubyte * len(raw)).from_buffer(raw)
    source, target = _Blob(len(raw), data), _Blob()
    try:
        if not crypt.CryptProtectData(c.byref(source), name, None, None, None, 1, c.byref(target)):
            raise OSError(c.get_last_error(), 'DPAPI encryption failed')
        return c.string_at(target.data, target.size)
    finally:
        for i in range(len(raw)): raw[i] = 0
        if target.data: k.LocalFree(c.cast(target.data, c.c_void_p))


def _paths():
    k, _ = _api()
    buffer = c.create_unicode_buffer(32768)
    n = k.GetSystemDirectoryW(buffer, len(buffer))
    if not n or n >= len(buffer): raise OSError(c.get_last_error(), 'system directory unavailable')
    # Both ancestors are Windows-controlled, not TEMP or a user-supplied path.
    directory = Path(buffer.value) / 'config' / 'systemprofile' / 'CSL-VPN-Tunnels'
    shell = c.WinDLL('shell32', use_last_error=True)
    shell.SHGetFolderPathW.argtypes = [w.HWND, c.c_int, w.HANDLE, w.DWORD, w.LPWSTR]
    shell.SHGetFolderPathW.restype = c.c_long
    folder = c.create_unicode_buffer(260)
    if shell.SHGetFolderPathW(None, 0x26, None, 0, folder) != 0:
        raise OSError('Program Files directory unavailable')
    return directory, Path(folder.value) / 'WireGuard' / 'wireguard.exe'


class WindowsWireGuardPlatform:
    def __init__(self):
        self.directory, self.exe = _paths()
        self._ensure_directory()

    def _ensure_directory(self):
        k, a = _api()
        sd = _descriptor(k, a, _DIRECTORY_SDDL)
        try:
            sa = _SecurityAttributes(c.sizeof(_SecurityAttributes), sd, False)
            if not k.CreateDirectoryW(str(self.directory), c.byref(sa)) and c.get_last_error() != 183:
                raise OSError(c.get_last_error(), 'cannot create protected tunnel directory')
        finally:
            k.LocalFree(sd)
        h = k.CreateFileW(str(self.directory), 0x00020080, 7, None, 3, 0x02200000, None)
        if h == _INVALID_HANDLE: raise OSError(c.get_last_error(), 'cannot inspect tunnel directory')
        sd, owner, dacl, rendered = c.c_void_p(), c.c_void_p(), c.c_void_p(), w.LPWSTR()
        try:
            info = _FileAttributes()
            if not k.GetFileInformationByHandleEx(h, 9, c.byref(info), c.sizeof(info)):
                raise OSError(c.get_last_error(), 'cannot inspect tunnel directory')
            if not info.attributes & 0x10 or info.attributes & 0x400:
                raise PermissionError('unsafe tunnel directory')
            err = a.GetSecurityInfo(h, 1, 5, c.byref(owner), None, c.byref(dacl), None, c.byref(sd))
            if err: raise OSError(err, 'cannot inspect tunnel directory security')
            if not owner or not dacl or not a.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 5, c.byref(rendered), None):
                raise PermissionError('cannot inspect tunnel directory security')
            if rendered.value.replace('D:PAI', 'D:P') != _DIRECTORY_SDDL:
                raise PermissionError('unsafe tunnel directory security')
        finally:
            if rendered: k.LocalFree(c.cast(rendered, c.c_void_p))
            if sd: k.LocalFree(sd)
            k.CloseHandle(h)

    def _path(self, name):
        return self.directory / (_check_name(name) + '.conf.dpapi')

    def _query(self, name):
        """Return (command, state), None if absent; marked-for-delete is busy."""
        _, a = _api()
        manager = a.OpenSCManagerW(None, None, 1)
        if not manager: raise OSError(c.get_last_error(), 'cannot open SCM')
        try:
            service = a.OpenServiceW(manager, 'WireGuardTunnel$' + _check_name(name), 0x5)
            if not service:
                err = c.get_last_error()
                if err == 1060: return None
                if err == 1072: return ('', 0)
                raise OSError(err, 'cannot query tunnel service')
            try:
                needed = w.DWORD()
                a.QueryServiceConfigW(service, None, 0, c.byref(needed))
                if not needed.value or needed.value > 65536: raise OSError('invalid service configuration')
                buf = c.create_string_buffer(needed.value)
                if not a.QueryServiceConfigW(service, buf, len(buf), c.byref(needed)):
                    raise OSError(c.get_last_error(), 'cannot query tunnel configuration')
                cfg = c.cast(buf, c.POINTER(_ServiceConfig)).contents
                status = _ServiceStatus()
                if not a.QueryServiceStatus(service, c.byref(status)):
                    raise OSError(c.get_last_error(), 'cannot query tunnel status')
                return (str(cfg.binary or ''), status.state)
            finally: a.CloseServiceHandle(service)
        finally: a.CloseServiceHandle(manager)

    def _owned(self, name, command):
        # Parse Windows command line with the system parser. Never uninstall a
        # same-named service unless its image and config match our exact paths.
        shell = c.WinDLL('shell32', use_last_error=True)
        shell.CommandLineToArgvW.argtypes = [w.LPCWSTR, c.POINTER(c.c_int)]
        shell.CommandLineToArgvW.restype = c.POINTER(w.LPWSTR)
        k, _ = _api(); count = c.c_int()
        argv = shell.CommandLineToArgvW(command, c.byref(count))
        if not argv: raise OSError(c.get_last_error(), 'cannot parse service command')
        try: args = [argv[i] for i in range(count.value)]
        finally: k.LocalFree(c.cast(argv, c.c_void_p))
        normalize = lambda path: os.path.normcase(os.path.normpath(path))
        return (len(args) == 3 and normalize(args[0]) == normalize(str(self.exe))
                and args[1].lower() == '/tunnelservice'
                and normalize(args[2]) == normalize(str(self._path(name))))

    def available(self, name):
        self._ensure_directory()
        return self._query(name) is None and not os.path.lexists(self._path(name))

    def _create_service(self, name):
        if not self.exe.is_file():
            raise TemporaryTunnelError('WireGuard is not installed')
        _, a = _api()
        manager = a.OpenSCManagerW(None, None, 3)  # CONNECT | CREATE_SERVICE
        if not manager: raise OSError(c.get_last_error(), 'cannot open SCM')
        command = subprocess.list2cmdline([str(self.exe), '/tunnelservice', str(self._path(name))])
        try:
            # Create as demand-start from the outset. /installtunnelservice
            # creates an automatic service, which can run before the owner
            # recovers its journal or honours changed auto-connect settings.
            service = a.CreateServiceW(manager, 'WireGuardTunnel$' + name, 'WireGuard Tunnel: ' + name,
                0x10017, 0x10, 3, 1, command, None, None, 'Nsi\0TcpIp\0\0', None, None)
            if not service: raise OSError(c.get_last_error(), 'cannot create tunnel service')
            try:
                # Match WireGuard's service SID type. On failure the journal
                # still owns this partially-created, demand-start service.
                sid_type = w.DWORD(1)
                if not a.ChangeServiceConfig2W(service, 5, c.byref(sid_type)):
                    raise OSError(c.get_last_error(), 'cannot configure tunnel service')
                if not a.StartServiceW(service, 0, None):
                    raise TemporaryTunnelError('cannot start tunnel service')
            finally: a.CloseServiceHandle(service)
        finally: a.CloseServiceHandle(manager)

    def _delete_service(self, name):
        _, a = _api()
        manager = a.OpenSCManagerW(None, None, 1)
        if not manager: raise OSError(c.get_last_error(), 'cannot open SCM')
        try:
            service = a.OpenServiceW(manager, 'WireGuardTunnel$' + _check_name(name), 0x10024)
            if not service:
                err = c.get_last_error()
                if err in (1060, 1072): return
                raise OSError(err, 'cannot open tunnel service for cleanup')
            try:
                status = _ServiceStatus()
                deadline = time.monotonic() + 30
                while True:
                    if not a.QueryServiceStatus(service, c.byref(status)):
                        raise OSError(c.get_last_error(), 'cannot query tunnel status')
                    if status.state == 1:  # STOPPED
                        break
                    if status.state not in (2, 3):  # START_PENDING / STOP_PENDING
                        if not a.ControlService(service, 1, c.byref(status)):
                            err = c.get_last_error()
                            if err not in (1062, 1061):
                                raise OSError(err, 'cannot stop tunnel service')
                    if time.monotonic() >= deadline:
                        raise TemporaryTunnelError('tunnel service stop pending')
                    time.sleep(.2)
                if not a.DeleteService(service):
                    err = c.get_last_error()
                    if err != 1072: raise OSError(err, 'cannot delete tunnel service')
            finally: a.CloseServiceHandle(service)
        finally: a.CloseServiceHandle(manager)

    def install(self, name, config):
        self._ensure_directory()
        if self._query(name) is not None: raise RuntimeError('tunnel service name in use')
        encrypted = _encrypt(name, config)
        k, a = _api(); sd = _descriptor(k, a, _FILE_SDDL)
        try:
            sa = _SecurityAttributes(c.sizeof(_SecurityAttributes), sd, False)
            handle = k.CreateFileW(str(self._path(name)), 0x40000000, 0, c.byref(sa), 1, 0x80200080, None)
        finally: k.LocalFree(sd)
        if handle == _INVALID_HANDLE: raise OSError(c.get_last_error(), 'cannot create encrypted tunnel configuration')
        import msvcrt
        try: fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
        except BaseException:
            k.CloseHandle(handle); raise
        with os.fdopen(fd, 'wb') as f:
            f.write(encrypted); f.flush(); os.fsync(f.fileno())
        # CreateService is exclusive: it cannot replace an existing service.
        # Check again to fail early; a race is still rejected by the SCM.
        if self._query(name) is not None: raise RuntimeError('tunnel service name in use')
        self._create_service(name)
        deadline = time.monotonic() + 30
        while True:
            entry = self._query(name)
            if entry is None or not entry[0] or not self._owned(name, entry[0]):
                raise TemporaryTunnelError('tunnel service ownership unavailable')
            if entry[1] == 4:
                break
            if entry[1] == 1 or time.monotonic() >= deadline:
                raise TemporaryTunnelError('tunnel service not running')
            time.sleep(.2)

    def uninstall(self, name):
        self._ensure_directory()
        entry = self._query(name)
        if entry is None: return
        if entry[0]:
            if not self._owned(name, entry[0]): raise PermissionError('service ownership mismatch')
            self._delete_service(name)
        deadline = time.monotonic() + 30
        while self._query(name) is not None:
            if time.monotonic() >= deadline: raise TemporaryTunnelError('tunnel service removal pending')
            time.sleep(.2)

    def remove_config(self, name):
        self._ensure_directory()
        try: self._path(name).unlink()
        except FileNotFoundError: pass

    def alive(self, name):
        entry = self._query(name)
        if entry is None: return False
        if not entry[0]: return False
        if not self._owned(name, entry[0]): raise PermissionError('service ownership mismatch')
        return entry[1] == 4
