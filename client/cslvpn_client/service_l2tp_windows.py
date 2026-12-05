"""Windows all-user L2TP profile primitives for service development.

Uses a separate journal-owned name, never writes credentials into scripts or
process arguments, and never assumes an interactive user profile. The RAS
connection lifecycle is deliberately not wired into the service yet.
"""
from __future__ import annotations

import ctypes as c
import base64
import ipaddress
import os
import subprocess
import threading
from functools import wraps
from ctypes import wintypes as w

from .service_setup_windows import _known_folder
from .service_tunnels import TemporaryTunnelError
from .service_wireguard_windows import _api, _check_name


class _Credentials(c.Structure):
    _pack_ = 4
    _fields_ = [('size', w.DWORD), ('mask', w.DWORD), ('username', w.WCHAR * 257),
                ('password', w.WCHAR * 257), ('domain', w.WCHAR * 16)]


def _ras():
    if not hasattr(c, 'WinDLL'): raise RuntimeError('RAS requires Windows')
    ras = c.WinDLL('rasapi32', use_last_error=True)
    ras.RasValidateEntryNameW.argtypes = [w.LPCWSTR, w.LPCWSTR]
    ras.RasValidateEntryNameW.restype = w.DWORD
    ras.RasSetCredentialsW.argtypes = [w.LPCWSTR, w.LPCWSTR, c.POINTER(_Credentials), w.BOOL]
    ras.RasSetCredentialsW.restype = w.DWORD
    ras.RasGetCredentialsW.argtypes = [w.LPCWSTR, w.LPCWSTR, c.POINTER(_Credentials)]
    ras.RasGetCredentialsW.restype = w.DWORD
    ras.RasDeleteEntryW.argtypes = [w.LPCWSTR, w.LPCWSTR]
    ras.RasDeleteEntryW.restype = w.DWORD
    return ras


def _validate_config(config):
    from .service_l2tp_config import L2tpConfig
    from .service_wireguard import _endpoint
    if not isinstance(config, L2tpConfig): raise ValueError('invalid L2TP configuration')
    if (type(config.host) is not str or len(config.host) > 128 or ':' in config.host
            or _endpoint(config.host + ':1') != config.host + ':1'):
        raise ValueError('invalid L2TP server')
    for index, item in enumerate((config.username, config.password, config.psk)):
        try:
            if (type(item) is not str or not item
                    or len(item.encode('utf-16-le', errors='strict')) // 2 > 256
                    or any(ord(ch) < 32 or ord(ch) == 127 for ch in item)
                    or (index and item == '*' * 16)):
                raise ValueError()
        except (ValueError, UnicodeError):
            raise ValueError('invalid L2TP credentials') from None
    if type(config.routes) is not tuple or not 1 <= len(config.routes) <= 64:
        raise ValueError('invalid L2TP routes')
    for route in config.routes:
        try:
            parsed = ipaddress.ip_network(route, strict=True)
            if parsed.version != 4 or parsed.prefixlen == 0 or str(parsed) != route:
                raise ValueError()
        except (ValueError, TypeError):
            raise ValueError('invalid L2TP routes') from None


class WindowsL2tpProfiles:
    # Existing common phonebook prototype. It is not safe for service use on
    # systems where non-administrators can write the phonebook.
    all_users = True

    def __init__(self):
        self.phonebook = _known_folder(0x23) / 'Microsoft' / 'Network' / 'Connections' / 'Pbk' / 'rasphone.pbk'
        k, _ = _api()
        buf = c.create_unicode_buffer(32768); n = k.GetSystemDirectoryW(buf, len(buf))
        if not n or n >= len(buf): raise OSError(c.get_last_error(), 'cannot find system directory')
        from pathlib import Path
        self.powershell = Path(buf.value) / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'

    def require_secure_phonebook(self):
        """Conservative admission gate; never repairs the shared phonebook.

        Network Configuration Operators may have write access on default
        installations. Treat them as untrusted until an access policy explicitly
        says otherwise. This is necessary but not sufficient for production:
        operations still require race-free ownership and crash recovery.
        """
        from .service_setup_windows import _safe_object
        _safe_object(self.phonebook, directory=False)
        for path in list(self.phonebook.parents)[:4]:
            _safe_object(path, directory=True)

    def available(self, name):
        _check_name(name)
        if not os.path.exists(self.phonebook): return True
        result = _ras().RasValidateEntryNameW(str(self.phonebook), name)
        if result == 0: return True
        if result == 183: return False
        raise OSError(result, 'cannot query all-user RAS phonebook')

    def _run(self, script):
        try:
            proc = subprocess.run([str(self.powershell), '-NoLogo', '-NoProfile', '-NonInteractive',
                                   '-ExecutionPolicy', 'Bypass', '-EncodedCommand',
                                   base64.b64encode(script.encode('utf-16-le')).decode('ascii')],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  creationflags=0x08000000, timeout=90, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise TemporaryTunnelError('RAS operation unavailable') from None
        if proc.returncode: raise TemporaryTunnelError('RAS profile operation failed')

    def create(self, name, config):
        _check_name(name)
        _validate_config(config)
        if not self.available(name): raise RuntimeError('RAS profile name in use')
        # Only names, strictly parsed host and canonical CIDRs appear in the
        # script. A disposable placeholder PSK is replaced via RasSetCredentials.
        scope = '-AllUserConnection ' if self.all_users else ''
        routes = ''.join(f"Add-VpnConnectionRoute -ConnectionName '{name}' {scope}-DestinationPrefix '{r}' -Confirm:$false -ErrorAction Stop | Out-Null\n" for r in config.routes)
        script = ("$ErrorActionPreference='Stop'\ntry {\n"
                  f"Add-VpnConnection -Name '{name}' -ServerAddress '{config.host}' {scope}"
                  "-TunnelType L2tp -L2tpPsk 'CSL-PLACEHOLDER-NOT-A-SECRET' "
                  "-AuthenticationMethod MSChapv2 -EncryptionLevel Required -SplitTunneling -Force "
                  "-ErrorAction Stop | Out-Null\n" + routes + "exit 0\n} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\n")
        self._run(script)
        if self.available(name): raise TemporaryTunnelError('RAS profile not created')
        self._after_profile_create()
        cred = _Credentials(); cred.size = c.sizeof(cred); cred.mask = 0x10
        try:
            cred.password = config.psk
            error = _ras().RasSetCredentialsW(str(self.phonebook), name, c.byref(cred), False)
            if error: raise OSError(error, 'cannot set RAS pre-shared key')
        finally:
            c.memset(c.byref(cred), 0, c.sizeof(cred))

    def _after_profile_create(self):
        # The all-user prototype is CI only and intentionally has no security
        # claim. The LocalSystem implementation overrides this mandatory hook.
        pass

    def remove(self, name):
        _check_name(name)
        if self.available(name): return
        result = _ras().RasDeleteEntryW(str(self.phonebook), name)
        if result: raise OSError(result, 'cannot delete owned RAS profile')
        if not self.available(name): raise OSError('RAS profile still exists')


_SYSTEM_PHONEBOOK_LOCK = threading.RLock()


def _system_phonebook_locked(method):
    @wraps(method)
    def locked(*args, **kwargs):
        with _SYSTEM_PHONEBOOK_LOCK:
            return method(*args, **kwargs)
    return locked


class WindowsSystemL2tpProfiles(WindowsL2tpProfiles):
    """Prototype a SYSTEM-only RAS phonebook, not an all-users VPN entry.

    The service is the dialer and owns system routes, so it need not expose the
    VPN entry in other users' Windows Settings. No wiring until access control,
    recovery, and routing have been demonstrated for this book.
    """
    all_users = False

    def __init__(self):
        super().__init__()
        self.phonebook = _known_folder(0x1a) / 'Microsoft' / 'Network' / 'Connections' / 'Pbk' / 'rasphone.pbk'
        k, _ = _api()
        buf = c.create_unicode_buffer(32768); n = k.GetSystemDirectoryW(buf, len(buf))
        if not n or n >= len(buf): raise OSError(c.get_last_error(), 'cannot find system directory')
        from pathlib import Path
        self.system_profile = Path(buf.value) / 'config' / 'systemprofile'
        # Never redirect this experimental system service to an interactive
        # user's profile if the host was accidentally run outside LocalSystem.
        import ntpath
        base = ntpath.normcase(ntpath.normpath(str(self.system_profile)))
        child = ntpath.normcase(ntpath.normpath(str(self.phonebook)))
        if not child.startswith(base + '\\'):
            raise PermissionError('SYSTEM phonebook path unavailable')

    @_system_phonebook_locked
    def require_secure_phonebook(self):
        from .service_setup_windows import _safe_object
        import ntpath
        _safe_object(self.phonebook, directory=False)
        stop = ntpath.normcase(ntpath.normpath(str(self.system_profile)))
        for path in self.phonebook.parents:
            _safe_object(path, directory=True)
            if ntpath.normcase(ntpath.normpath(str(path))) == stop:
                return
        raise PermissionError('SYSTEM phonebook path unavailable')

    @_system_phonebook_locked
    def prepare_secure_phonebook(self):
        """Create only missing SYSTEM-profile components with protected ACLs.

        Never repair a pre-existing path, follow a reparse point, or alter the
        permissions on any existing shared phonebook or VPN entry.
        """
        from .service_setup_windows import _safe_object
        from .service_wireguard_windows import (_DIRECTORY_SDDL, _FILE_SDDL,
            _INVALID_HANDLE, _SecurityAttributes, _descriptor)
        _safe_object(self.system_profile, directory=True)
        k, a = _api()
        paths = list(self.phonebook.parent.relative_to(self.system_profile).parts)
        current = self.system_profile
        for part in paths:
            current = current / part
            if not os.path.lexists(current):
                sd = _descriptor(k, a, _DIRECTORY_SDDL)
                try:
                    sa = _SecurityAttributes(c.sizeof(_SecurityAttributes), sd, False)
                    if not k.CreateDirectoryW(str(current), c.byref(sa)) and c.get_last_error() != 183:
                        raise OSError(c.get_last_error(), 'cannot create SYSTEM phonebook directory')
                finally:
                    k.LocalFree(sd)
            _safe_object(current, directory=True)
        if not os.path.lexists(self.phonebook):
            sd = _descriptor(k, a, _FILE_SDDL)
            try:
                sa = _SecurityAttributes(c.sizeof(_SecurityAttributes), sd, False)
                handle = k.CreateFileW(str(self.phonebook), 0x40000000, 0, c.byref(sa), 1, 0x00200080, None)
            finally:
                k.LocalFree(sd)
            if handle == _INVALID_HANDLE:
                if c.get_last_error() != 80: raise OSError(c.get_last_error(), 'cannot create SYSTEM phonebook')
            else:
                k.CloseHandle(handle)
        self.require_secure_phonebook()

    @_system_phonebook_locked
    def available(self, name):
        self.prepare_secure_phonebook()
        return super().available(name)

    def _after_profile_create(self):
        # Verify before placing any real PSK in the OS credential store.
        self.require_secure_phonebook()

    @_system_phonebook_locked
    def create(self, name, config):
        from .service_sstp_config import SstpConfig, validate_sstp_config
        self.prepare_secure_phonebook()
        if type(config) is SstpConfig:
            _check_name(name)
            validate_sstp_config(config)
            if not self.available(name): raise RuntimeError('RAS profile name in use')
            routes = ''.join(f"Add-VpnConnectionRoute -ConnectionName '{name}' -DestinationPrefix '{r}' -Confirm:$false -ErrorAction Stop | Out-Null\n" for r in config.routes)
            # No credentials in process arguments and no option to bypass the
            # system SSTP certificate or hostname validation.
            script = ("$ErrorActionPreference='Stop'\ntry {\n"
                f"Add-VpnConnection -Name '{name}' -ServerAddress '{config.server}' "
                "-TunnelType Sstp -AuthenticationMethod MSChapv2 -EncryptionLevel Required "
                "-SplitTunneling -Force -ErrorAction Stop | Out-Null\n" + routes +
                "exit 0\n} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\n")
            self._run(script)
            if self.available(name): raise TemporaryTunnelError('RAS profile not created')
        else:
            super().create(name, config)
        self.require_secure_phonebook()

    @_system_phonebook_locked
    def identity(self, name):
        import uuid
        _check_name(name)
        if self.available(name): return None
        command = ("$ErrorActionPreference='Stop'; try { "
                   f"$p=Get-VpnConnection -Name '{name}' -ErrorAction Stop; "
                   "if ($null -eq $p -or $p.AllUserConnection) { exit 1 }; "
                   "[Console]::Out.Write($p.Guid.ToString()); exit 0 } catch { exit 1 }")
        try:
            proc = subprocess.run([str(self.powershell), '-NoLogo', '-NoProfile', '-NonInteractive',
                  '-ExecutionPolicy', 'Bypass', '-EncodedCommand',
                  base64.b64encode(command.encode('utf-16-le')).decode('ascii')],
                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=0x08000000,
                  timeout=30, check=False)
            if proc.returncode: raise OSError('cannot inspect SYSTEM VPN identity')
            text = proc.stdout.decode('ascii', errors='strict').strip().strip('{}')
            identity = str(uuid.UUID(text))
            if uuid.UUID(identity).int == 0: raise ValueError()
        except (ValueError, UnicodeError, OSError, subprocess.TimeoutExpired):
            raise OSError('cannot inspect SYSTEM VPN identity') from None
        self.require_secure_phonebook()
        return identity

    @_system_phonebook_locked
    def remove_owned(self, name, guid):
        if self.identity(name) != guid: raise PermissionError('SYSTEM VPN identity mismatch')
        super().remove(name)
        if self.identity(name) is not None: raise OSError('SYSTEM VPN profile still exists')

    def new_session(self):
        from .service_ras_dial import RasDialSession
        return RasDialSession()

    @_system_phonebook_locked
    def start(self, session, name, config):
        self.require_secure_phonebook()
        session.start(str(self.phonebook), name, config.username, config.password)

    def stop(self, name, session):
        _check_name(name)
        session.close()
