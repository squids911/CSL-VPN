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
    if (type(config.host) is not str or ':' in config.host
            or _endpoint(config.host + ':1') != config.host + ':1'):
        raise ValueError('invalid L2TP server')
    for item in (config.username, config.password, config.psk):
        if (type(item) is not str or not item or len(item) > 256
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in item)):
            raise ValueError('invalid L2TP credentials')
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
        routes = ''.join(f"Add-VpnConnectionRoute -ConnectionName '{name}' -AllUserConnection -DestinationPrefix '{r}' -Confirm:$false -ErrorAction Stop | Out-Null\n" for r in config.routes)
        script = ("$ErrorActionPreference='Stop'\ntry {\n"
                  f"Add-VpnConnection -Name '{name}' -ServerAddress '{config.host}' -AllUserConnection "
                  "-TunnelType L2tp -L2tpPsk 'CSL-PLACEHOLDER-NOT-A-SECRET' "
                  "-AuthenticationMethod MSChapv2 -EncryptionLevel Required -SplitTunneling -Force "
                  "-ErrorAction Stop | Out-Null\n" + routes + "exit 0\n} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\n")
        self._run(script)
        if self.available(name): raise TemporaryTunnelError('RAS profile not created')
        cred = _Credentials(); cred.size = c.sizeof(cred); cred.mask = 0x10
        try:
            cred.password = config.psk
            error = _ras().RasSetCredentialsW(str(self.phonebook), name, c.byref(cred), False)
            if error: raise OSError(error, 'cannot set RAS pre-shared key')
        finally:
            c.memset(c.byref(cred), 0, c.sizeof(cred))

    def remove(self, name):
        _check_name(name)
        if self.available(name): return
        result = _ras().RasDeleteEntryW(str(self.phonebook), name)
        if result: raise OSError(result, 'cannot delete owned RAS profile')
        if not self.available(name): raise OSError('RAS profile still exists')
