"""Durable ownership intents for service-created Windows tunnel services.

An intent is flushed before installing a randomly named tunnel. After a crash,
only names in this protected journal may be considered for cleanup. Records
contain no configuration, credentials, endpoints or caller-supplied paths.
"""
from __future__ import annotations

import json
import re
import secrets
import threading

from .service_preferences import WindowsRegistryBackend

TUNNEL_JOURNAL_PATH = r'SOFTWARE\CSL\VPN-Service\TunnelOwnership'
TUNNEL_JOURNAL_VALUE = 'OwnershipV1'
_PREFIX = 'cslv-'
_NAME = re.compile(r'cslv-[0-9a-f]{20}\Z')
_MAX = 8


def _encode(entries):
    from .service_runtime import valid_network_id
    if (type(entries) is not dict or len(entries) > _MAX
            or any(not valid_network_id(slug) or type(name) is not str or not _NAME.fullmatch(name)
                   for slug, name in entries.items()) or len(set(entries.values())) != len(entries)):
        raise ValueError('invalid tunnel ownership records')
    return json.dumps({'version': 1, 'entries': entries}, separators=(',', ':'), sort_keys=True).encode('ascii')


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate tunnel ownership field')
        result[key] = value
    return result


def _decode(raw):
    if type(raw) is not bytes or not raw or len(raw) > 2048:
        raise ValueError('invalid tunnel ownership records')
    try:
        value = json.loads(raw.decode('ascii'), object_pairs_hook=_unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError('invalid tunnel ownership records') from None
    if (type(value) is not dict or set(value) != {'version', 'entries'}
            or type(value['version']) is not int or value['version'] != 1):
        raise ValueError('invalid tunnel ownership records')
    _encode(value['entries'])
    return value['entries']


class TunnelOwnershipJournal:
    def __init__(self, backend):
        self._backend = backend
        self._lock = threading.RLock()
        self._poisoned = False
        raw = backend.read()
        self._entries = {} if raw is None else _decode(raw)

    def _require_healthy(self):
        if self._poisoned:
            raise RuntimeError('tunnel ownership outcome unknown; restart required')

    def entries(self):
        with self._lock:
            self._require_healthy()
            return dict(self._entries)

    def _commit(self, entries):
        raw = _encode(entries)
        try:
            self._backend.write_durable(raw)
        except BaseException:
            self._poisoned = True
            raise
        self._entries = entries

    def reserve(self, slug, *, available):
        from .service_runtime import valid_network_id
        if not valid_network_id(slug) or not callable(available):
            raise ValueError('invalid network identifier')
        with self._lock:
            self._require_healthy()
            if slug in self._entries or len(self._entries) >= _MAX:
                raise RuntimeError('tunnel ownership already reserved')
            for _ in range(10):
                name = _PREFIX + secrets.token_hex(10)
                if name not in self._entries.values() and available(name) is True:
                    break
            else:
                raise RuntimeError('could not allocate tunnel name')
            entries = dict(self._entries)
            entries[slug] = name
            self._commit(entries)
            return name

    def release(self, slug, name):
        with self._lock:
            self._require_healthy()
            if self._entries.get(slug) != name:
                raise RuntimeError('tunnel ownership mismatch')
            entries = dict(self._entries)
            del entries[slug]
            self._commit(entries)


class WindowsTunnelJournalBackend(WindowsRegistryBackend):
    def __init__(self, path=TUNNEL_JOURNAL_PATH):
        super().__init__(path=path)

    def read(self):
        try:
            raw, kind = self._winreg.QueryValueEx(self._key, TUNNEL_JOURNAL_VALUE)
        except FileNotFoundError:
            return None
        if kind != self._winreg.REG_BINARY:
            raise ValueError('invalid tunnel ownership value')
        _decode(raw)
        return raw

    def write_durable(self, raw):
        _decode(raw)
        self._winreg.SetValueEx(self._key, TUNNEL_JOURNAL_VALUE, 0, self._winreg.REG_BINARY, raw)
        self._winreg.FlushKey(self._key)
