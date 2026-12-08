"""Windows SCM adapter for Setup.exe. Never run on another platform."""
from __future__ import annotations

import ctypes as c
import os
import subprocess
import time
from ctypes import wintypes as w
from pathlib import Path

from .service_host import SERVICE_NAME
from .service_setup import SetupError, UnsafeLegacyProfile
from .service_wireguard_windows import (_api, _ServiceConfig, _ServiceStatus,
                                        _FileAttributes, _INVALID_HANDLE)


class _ProcessEntry(c.Structure):
    _fields_ = [('size', w.DWORD), ('usage', w.DWORD), ('pid', w.DWORD),
                ('heap', c.c_size_t), ('module', w.DWORD), ('threads', w.DWORD),
                ('parent', w.DWORD), ('priority', c.c_long), ('flags', w.DWORD),
                ('exe', w.WCHAR * 260)]


class _AclSize(c.Structure):
    _fields_ = [('count', w.DWORD), ('bytes_in_use', w.DWORD), ('bytes_free', w.DWORD)]


class _AceHeader(c.Structure):
    _fields_ = [('type', c.c_ubyte), ('flags', c.c_ubyte), ('size', w.WORD)]


_TRUSTED = frozenset(('S-1-5-18', 'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'))
_WRITE_MASK = 0x500D0156  # generic all/write, owner/DACL/delete, file/dir mutation


def _known_folder(csidl):
    shell = c.WinDLL('shell32', use_last_error=True)
    shell.SHGetFolderPathW.argtypes = [w.HWND, c.c_int, w.HANDLE, w.DWORD, w.LPWSTR]
    shell.SHGetFolderPathW.restype = c.c_long
    buf = c.create_unicode_buffer(260)
    if shell.SHGetFolderPathW(None, csidl, None, 0, buf) != 0:
        raise OSError('cannot resolve Windows folder')
    return Path(buf.value)


def _safe_object(path, *, directory):
    """Check opened object, owner and every allow ACE; reject reparse points.

    No file/directory is created, repaired, followed through a reparse point or
    trusted on an access-check failure. Parent directories are checked too.
    """
    k, a = _api()
    h = k.CreateFileW(str(path), 0x00020080, 7, None, 3, 0x02200000 if directory else 0x00200000, None)
    if h == _INVALID_HANDLE: raise OSError(c.get_last_error(), 'cannot inspect setup path')
    sd, owner, acl = c.c_void_p(), c.c_void_p(), c.c_void_p()
    try:
        info = _FileAttributes()
        if not k.GetFileInformationByHandleEx(h, 9, c.byref(info), c.sizeof(info)):
            raise OSError(c.get_last_error(), 'cannot inspect setup path')
        if bool(info.attributes & 0x10) != directory or info.attributes & 0x400:
            raise PermissionError('unsafe setup path')
        err = a.GetSecurityInfo(h, 1, 5, c.byref(owner), None, c.byref(acl), None, c.byref(sd))
        if err: raise OSError(err, 'cannot inspect setup path ACL')
        if not owner or not acl: raise PermissionError('missing setup path ACL')
        a.ConvertSidToStringSidW.argtypes = [c.c_void_p, c.POINTER(w.LPWSTR)]
        a.ConvertSidToStringSidW.restype = w.BOOL
        def sid_string(sid):
            result = w.LPWSTR()
            if not a.ConvertSidToStringSidW(sid, c.byref(result)):
                raise OSError(c.get_last_error(), 'cannot inspect ACL principal')
            try: return result.value
            finally: k.LocalFree(c.cast(result, c.c_void_p))
        if sid_string(owner) not in _TRUSTED:
            raise PermissionError('untrusted setup path owner')
        a.GetAclInformation.argtypes = [c.c_void_p, c.c_void_p, w.DWORD, w.DWORD]
        a.GetAclInformation.restype = w.BOOL
        a.GetAce.argtypes = [c.c_void_p, w.DWORD, c.POINTER(c.c_void_p)]; a.GetAce.restype = w.BOOL
        aclinfo = _AclSize()
        if not a.GetAclInformation(acl, c.byref(aclinfo), c.sizeof(aclinfo), 2):
            raise OSError(c.get_last_error(), 'cannot inspect ACL')
        for i in range(aclinfo.count):
            ace = c.c_void_p()
            if not a.GetAce(acl, i, c.byref(ace)):
                raise OSError(c.get_last_error(), 'cannot inspect ACL entry')
            header = c.cast(ace, c.POINTER(_AceHeader)).contents
            if header.type in (1, 6):  # deny ACEs never add access
                continue
            if header.type not in (0, 5):
                raise PermissionError('unsupported ACL entry')
            if header.size < 12: raise PermissionError('invalid ACL entry')
            mask = c.c_uint32.from_address(ace.value + 4).value
            if not mask & _WRITE_MASK: continue
            offset = 8
            if header.type == 5:  # ACCESS_ALLOWED_OBJECT_ACE
                if header.size < 16: raise PermissionError('invalid object ACL entry')
                flags = c.c_uint32.from_address(ace.value + 8).value
                if flags & ~3: raise PermissionError('invalid object ACL entry')
                offset = 12 + (16 if flags & 1 else 0) + (16 if flags & 2 else 0)
            if offset + 8 > header.size: raise PermissionError('invalid ACL SID')
            principal = sid_string(c.c_void_p(ace.value + offset))
            # CREATOR OWNER only as an inherit-only template; concrete object
            # owner above must still be trusted and every child is checked.
            if principal not in _TRUSTED and not (principal == 'S-1-3-0' and header.flags & 8):
                raise PermissionError('untrusted writable setup path')
    finally:
        if sd: k.LocalFree(sd)
        k.CloseHandle(h)


def _client_running():
    k, _ = _api()
    k.CreateToolhelp32Snapshot.argtypes = [w.DWORD, w.DWORD]; k.CreateToolhelp32Snapshot.restype = w.HANDLE
    k.Process32FirstW.argtypes = [w.HANDLE, c.POINTER(_ProcessEntry)]; k.Process32FirstW.restype = w.BOOL
    k.Process32NextW.argtypes = [w.HANDLE, c.POINTER(_ProcessEntry)]; k.Process32NextW.restype = w.BOOL
    snap = k.CreateToolhelp32Snapshot(2, 0)
    if snap == _INVALID_HANDLE: raise OSError(c.get_last_error(), 'cannot enumerate client processes')
    try:
        entry = _ProcessEntry(); entry.size = c.sizeof(entry)
        ok = k.Process32FirstW(snap, c.byref(entry))
        if not ok: raise OSError(c.get_last_error(), 'cannot enumerate client processes')
        while ok:
            if entry.exe.casefold() == 'csl-vpn.exe': return True
            ok = k.Process32NextW(snap, c.byref(entry))
        if c.get_last_error() != 18: raise OSError(c.get_last_error(), 'cannot enumerate client processes')
        return False
    finally: k.CloseHandle(snap)


def _command_args(command):
    shell, (k, _) = c.WinDLL('shell32', use_last_error=True), _api()
    shell.CommandLineToArgvW.argtypes = [w.LPCWSTR, c.POINTER(c.c_int)]
    shell.CommandLineToArgvW.restype = c.POINTER(w.LPWSTR)
    count = c.c_int(); argv = shell.CommandLineToArgvW(command, c.byref(count))
    if not argv: raise OSError(c.get_last_error(), 'cannot parse service image')
    try: return [argv[i] for i in range(count.value)]
    finally: k.LocalFree(c.cast(argv, c.c_void_p))


class WindowsServiceSetup:
    def __init__(self):
        self.directory = _known_folder(0x26) / 'CSL-VPN'
        self.exe = self.directory / 'CSL-VPN-Service.exe'
        self.legacy = _known_folder(0x23) / 'CSL-VPN'

    def validate_paths(self, *, before_copy):
        self._validate_paths(before_copy=before_copy, include_legacy=True)

    def validate_install_paths_only(self, *, before_copy):
        # This is valid only when installing the separate clean-profile service
        # mode, which must never open legacy data as LocalSystem.
        self._validate_paths(before_copy=before_copy, include_legacy=False)

    def _validate_paths(self, *, before_copy, include_legacy):
        # Program Files and ProgramData themselves are OS-controlled roots.
        # Refuse insecure preexisting directories/files, never silently fix them.
        items = [(self.directory, True, not before_copy),
                 (self.exe, False, not before_copy)]
        if include_legacy:
            items.extend([(self.legacy, True, False), (self.legacy / 'client.json', False, False)])
        for item, directory, required in items:
            if os.path.lexists(item):
                try:
                    _safe_object(item, directory=directory)
                except PermissionError:
                    if item == self.legacy or item == self.legacy / 'client.json':
                        raise UnsafeLegacyProfile('legacy profile security check failed') from None
                    raise
            elif required:
                raise SetupError('required installation file missing')

    def legacy_client_running(self): return _client_running()

    def _open(self, rights):
        _, a = _api()
        manager = a.OpenSCManagerW(None, None, 1)
        if not manager: raise OSError(c.get_last_error(), 'cannot open SCM')
        h = a.OpenServiceW(manager, SERVICE_NAME, rights)
        if not h:
            err = c.get_last_error(); a.CloseServiceHandle(manager)
            if err == 1060: return a, None, None
            raise OSError(err, 'cannot open service')
        return a, manager, h

    @staticmethod
    def _close(a, manager, h):
        if h: a.CloseServiceHandle(h)
        if manager: a.CloseServiceHandle(manager)

    def service_state(self):
        a, manager, service = self._open(4)
        if not service: return None
        try:
            status = _ServiceStatus()
            if not a.QueryServiceStatus(service, c.byref(status)):
                raise OSError(c.get_last_error(), 'cannot query service')
            return 'stopped' if status.state == 1 else 'running'
        finally: self._close(a, manager, service)

    def require_owned_service(self):
        a, manager, service = self._open(1)
        if not service: raise SetupError('service disappeared')
        try:
            needed = w.DWORD(); a.QueryServiceConfigW(service, None, 0, c.byref(needed))
            if not needed.value or needed.value > 65536: raise SetupError('invalid service configuration')
            buf = c.create_string_buffer(needed.value)
            if not a.QueryServiceConfigW(service, buf, len(buf), c.byref(needed)):
                raise OSError(c.get_last_error(), 'cannot query service configuration')
            config = c.cast(buf, c.POINTER(_ServiceConfig)).contents
            args = _command_args(config.binary or '')
            norm = lambda p: os.path.normcase(os.path.normpath(p))
            if (len(args) != 2 or norm(args[0]) != norm(str(self.exe))
                    or args[1] not in ('--experimental-wireguard', '--experimental-multiprotocol',
                                       '--experimental-multiprotocol-clean-profile')
                    or (config.account or '').casefold() not in ('localsystem', r'.\localsystem')):
                raise PermissionError('service registration is not owned by this installation')
        finally: self._close(a, manager, service)

    def stop_service(self):
        a, manager, service = self._open(0x24)
        if not service: return
        try:
            deadline = time.monotonic() + 90
            while True:
                status = _ServiceStatus()
                if not a.QueryServiceStatus(service, c.byref(status)):
                    raise OSError(c.get_last_error(), 'cannot query service')
                if status.state == 1: return
                if status.state not in (2, 3) and not a.ControlService(service, 1, c.byref(status)):
                    err = c.get_last_error()
                    if err not in (1061, 1062): raise OSError(err, 'cannot stop service')
                if time.monotonic() >= deadline: raise SetupError('service stop timed out')
                time.sleep(.2)
        finally: self._close(a, manager, service)

    def create_service(self):
        self._create_service(clean_profile=False)

    def create_clean_service(self):
        self._create_service(clean_profile=True)

    def _create_service(self, *, clean_profile):
        _, a = _api()
        manager = a.OpenSCManagerW(None, None, 3)
        if not manager: raise OSError(c.get_last_error(), 'cannot open SCM')
        try:
            mode = '--experimental-multiprotocol-clean-profile' if clean_profile else '--experimental-multiprotocol'
            cmd = subprocess.list2cmdline([str(self.exe), mode])
            service = a.CreateServiceW(manager, SERVICE_NAME, 'CSL-VPN Client', 0x10017,
                0x10, 2, 1, cmd, None, None, None, None, None)
            if not service: raise OSError(c.get_last_error(), 'cannot create service')
            a.CloseServiceHandle(service)
        finally: a.CloseServiceHandle(manager)

    def configure_service(self):
        self._configure_service(clean_profile=False)

    def configure_clean_service(self):
        self._configure_service(clean_profile=True)

    def _configure_service(self, *, clean_profile):
        # Existing registration and exact binary were verified first.
        a, manager, service = self._open(2)
        if not service: raise SetupError('service disappeared')
        try:
            a.ChangeServiceConfigW.argtypes = [w.HANDLE, w.DWORD, w.DWORD, w.DWORD, w.LPCWSTR,
                w.LPCWSTR, c.c_void_p, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR]
            a.ChangeServiceConfigW.restype = w.BOOL
            mode = '--experimental-multiprotocol-clean-profile' if clean_profile else '--experimental-multiprotocol'
            cmd = subprocess.list2cmdline([str(self.exe), mode])
            if not a.ChangeServiceConfigW(service, 0xffffffff, 2, 0xffffffff, cmd, None, None, None, None, None, None):
                raise OSError(c.get_last_error(), 'cannot configure service')
        finally: self._close(a, manager, service)

    def start_service(self):
        a, manager, service = self._open(0x14)
        if not service: raise SetupError('service disappeared')
        try:
            if not a.StartServiceW(service, 0, None):
                raise OSError(c.get_last_error(), 'cannot start service')
            deadline = time.monotonic() + 90
            while True:
                status = _ServiceStatus()
                if not a.QueryServiceStatus(service, c.byref(status)):
                    raise OSError(c.get_last_error(), 'cannot query service')
                if status.state == 4: return
                if status.state == 1: raise SetupError('service startup failed')
                if time.monotonic() >= deadline: raise SetupError('service startup timed out')
                time.sleep(.2)
        finally: self._close(a, manager, service)

    def cleanup_tunnels(self):
        from .core_lease import WindowsCoreLease
        from .service_tunnel_journal import TunnelOwnershipJournal, WindowsTunnelJournalBackend
        from .service_owned_wireguard import OwnedWireGuardDriver
        from .service_wireguard_windows import WindowsWireGuardPlatform
        from .service_ras_journal import RasOwnershipJournal, WindowsRasJournalBackend
        with WindowsCoreLease():
            # Setup runs as an elevated user, not in LocalSystem's profile.
            # Do not touch that user's phonebook or pretend a RAS dial is gone.
            # Until SYSTEM-side recovery exists, retain the service registration
            # whenever an experimental RAS intent is present or unreadable.
            ras_backend = WindowsRasJournalBackend()
            try:
                if RasOwnershipJournal(ras_backend).entries():
                    raise SetupError('RAS ownership requires LocalSystem recovery before uninstall')
            finally:
                ras_backend.close()
            backend = WindowsTunnelJournalBackend()
            try:
                journal = TunnelOwnershipJournal(backend)
                driver = OwnedWireGuardDriver(journal, WindowsWireGuardPlatform(), lambda _: None)
                driver.recover()
            finally:
                backend.close()

    def delete_service(self):
        a, manager, service = self._open(0x10000)
        if not service: return
        try:
            if not a.DeleteService(service): raise OSError(c.get_last_error(), 'cannot delete service')
        finally: self._close(a, manager, service)
        deadline = time.monotonic() + 30
        while True:
            try: state = self.service_state()
            except OSError as exc:
                if exc.errno != 1072: raise
                state = 'pending'
            if state is None: return
            if time.monotonic() >= deadline: raise SetupError('service deletion timed out')
            time.sleep(.2)
