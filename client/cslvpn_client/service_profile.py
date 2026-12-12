"""Experimental service-owned profile storage; used only in isolated CI mode.

A whole versioned profile is one registry value beneath a protected machine key.
The migration reads the old profile but never changes or deletes it. This is a
building block only: real-profile migration must not be enabled until a
single-writer service and full service-backed GUI have been implemented.
"""
from __future__ import annotations

import json
import threading
from dataclasses import asdict

from .service_preferences import WindowsRegistryBackend
from .settings import ClientState, NetworkProfile

PROFILE_REG_PATH = r"SOFTWARE\CSL\VPN-Service\Profile"
# Explicit clean-profile installs use a fresh store and never parse/overwrite the
# previous protected profile, which may have a schema from an older client.
CLEAN_PROFILE_REG_PATH = r"SOFTWARE\CSL\VPN-Service\CleanProfile"
PROFILE_REG_VALUE = "ProfileV1"
MAX_PROFILE_BYTES = 4 * 1024 * 1024


def _check_fields(value: object, template: dict, *, nullable_int=()) -> None:
    if not isinstance(value, dict) or set(value) != set(template):
        raise ValueError("invalid profile fields")
    for name, expected in template.items():
        item = value[name]
        if name in nullable_int:
            if item is not None and (type(item) is not int or item <= 0):
                raise ValueError("invalid profile field")
        elif type(item) is not type(expected):
            raise ValueError("invalid profile field")


def _validate_state(value: object) -> None:
    template = asdict(ClientState())
    _check_fields(value, template)
    if value['master_password'] != '':
        raise ValueError("temporary password must not be persisted")
    network_template = asdict(NetworkProfile(slug=''))
    for slug, network in value['networks'].items():
        if type(slug) is not str or not slug:
            raise ValueError("invalid network identifier")
        _check_fields(network, network_template, nullable_int=('member_id',))
        if network['slug'] != slug:
            raise ValueError("network identifier mismatch")


def _encode(state: ClientState) -> bytes:
    if not isinstance(state, ClientState):
        raise ValueError("invalid client state")
    value = asdict(state)
    value['master_password'] = ''
    _validate_state(value)
    try:
        raw = json.dumps({'version': 1, 'state': value}, ensure_ascii=False,
                         allow_nan=False, separators=(',', ':')).encode('utf-8')
    except (TypeError, RecursionError, UnicodeError) as exc:
        raise ValueError("invalid profile contents") from exc
    if len(raw) > MAX_PROFILE_BYTES:
        raise ValueError("profile too large")
    return raw


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate profile field")
        out[key] = value
    return out


def _decode(raw: bytes) -> ClientState:
    if type(raw) is not bytes or not raw or len(raw) > MAX_PROFILE_BYTES:
        raise ValueError("invalid stored profile")
    try:
        envelope = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid number')))
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError("invalid stored profile") from exc
    if (type(envelope) is not dict or set(envelope) != {'version', 'state'}
            or type(envelope['version']) is not int or envelope['version'] != 1):
        raise ValueError("unsupported stored profile")
    _validate_state(envelope['state'])
    return ClientState.from_dict(envelope['state'])


class ServiceProfileStore:
    """Single-owner store; callers must serialize mutations of ClientCore.state."""

    def __init__(self, backend, initial):
        self._backend = backend
        self._lock = threading.RLock()
        self._poisoned = False
        raw = backend.read()
        if raw is None:
            # Validate the complete legacy profile before the first write.
            raw = _encode(initial())
            backend.write(raw)
        else:
            _decode(raw)  # fail closed; do not overwrite a corrupt profile
        self._raw = raw

    @property
    def healthy(self) -> bool:
        with self._lock:
            return not self._poisoned

    def read(self) -> ClientState:
        with self._lock:
            if self._poisoned:
                raise RuntimeError('profile commit outcome unknown; restart required')
            return _decode(self._raw)  # callers receive independent copies

    def replace(self, state: ClientState) -> None:
        raw = _encode(state)
        with self._lock:
            if self._poisoned:
                raise RuntimeError('profile commit outcome unknown; restart required')
            self._backend.write(raw)  # publish only after successful write
            self._raw = raw

    def replace_durable(self, state: ClientState) -> None:
        """Flush a sensitive transaction before allowing its intent to clear.

        A write/flush failure can still have modified the registry. Disable
        further use until the owner restarts and reloads the actual value.
        """
        raw = _encode(state)
        with self._lock:
            if self._poisoned:
                raise RuntimeError('profile commit outcome unknown; restart required')
            try:
                self._backend.write_durable(raw)
            except BaseException:
                self._poisoned = True
                raise
            self._raw = raw


class WindowsProfileBackend(WindowsRegistryBackend):
    """Registry value restricted to LocalSystem and elevated administrators."""

    def __init__(self, path=PROFILE_REG_PATH):
        super().__init__(path=path)

    def read(self):
        try:
            value, kind = self._winreg.QueryValueEx(self._key, PROFILE_REG_VALUE)
        except FileNotFoundError:
            return None
        if kind != self._winreg.REG_BINARY or type(value) is not bytes or len(value) > MAX_PROFILE_BYTES:
            raise ValueError("invalid profile registry value")
        return value

    def write(self, raw):
        _decode(raw)
        self._winreg.SetValueEx(self._key, PROFILE_REG_VALUE, 0, self._winreg.REG_BINARY, raw)

    def write_durable(self, raw):
        self.write(raw)
        self._winreg.FlushKey(self._key)
