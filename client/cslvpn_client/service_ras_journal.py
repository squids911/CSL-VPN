"""Experimental RAS transaction journal and fail-closed recovery policy.

Not wired to the installed service. RAS enumeration is not proof that a
pending dial is absent; a process crash during or after RasDial leaves that
attempt blocked until a stronger, independently verified recovery mechanism
exists. Records contain no credentials, server addresses or arbitrary paths.
"""
from __future__ import annotations

import json
import re
import secrets
import threading
import uuid

from .service_preferences import WindowsRegistryBackend

PATH = r'SOFTWARE\CSL\VPN-Service\RasOwnership'
VALUE = 'RasOwnershipV1'
_NAME = re.compile(r'cslv-[0-9a-f]{20}\Z')
_PHASES = frozenset(('reserved', 'creating', 'prepared', 'dialing'))


def _guid(value):
    if type(value) is not str: raise ValueError('invalid RAS profile identity')
    try:
        parsed = uuid.UUID(value)
        if not parsed.int or value != str(parsed): raise ValueError()
    except (ValueError, AttributeError):
        raise ValueError('invalid RAS profile identity') from None
    return value


def _encode(entries):
    from .service_runtime import valid_network_id
    if type(entries) is not dict or len(entries) > 8: raise ValueError('invalid RAS journal')
    names = set()
    for slug, record in entries.items():
        if (not valid_network_id(slug) or type(record) is not dict
                or set(record) != {'name', 'phase', 'guid'}
                or type(record['name']) is not str or not _NAME.fullmatch(record['name'])
                or record['name'] in names or type(record['phase']) is not str or record['phase'] not in _PHASES):
            raise ValueError('invalid RAS journal')
        names.add(record['name'])
        if record['phase'] in ('prepared', 'dialing'):
            _guid(record['guid'])
        elif record['guid'] is not None:
            raise ValueError('invalid RAS journal')
    return json.dumps({'version': 1, 'entries': entries}, sort_keys=True, separators=(',', ':')).encode('ascii')


def _decode(raw):
    if type(raw) is not bytes or not raw or len(raw) > 4096: raise ValueError('invalid RAS journal')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result: raise ValueError('duplicate RAS journal field')
            result[key] = value
        return result
    try:
        value = json.loads(raw.decode('ascii'), object_pairs_hook=unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if type(value) is not dict or set(value) != {'version', 'entries'} or type(value['version']) is not int or value['version'] != 1:
            raise ValueError()
        _encode(value['entries'])
        return value['entries']
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError('invalid RAS journal') from None


def recovery_action(record, *, present, guid=None):
    """Return release/remove/block without mutating the profile or journal.

    `present` must come from a successful OS query; inaccessible is never False.
    `guid` must come from the protected phonebook, not a name or display text.
    Even if absent, an in-flight dial cannot be proven gone by enumeration.
    Creating is also uncertain: a PowerShell/CIM timeout or service crash can
    leave a provider operation that creates the entry after this observation.
    """
    _encode({'check': record})
    if type(present) is not bool: raise ValueError('invalid RAS observation')
    if guid is not None: _guid(guid)
    if not present and guid is not None: raise ValueError('invalid RAS observation')
    if record['phase'] in ('creating', 'dialing'): return 'block'
    if not present: return 'release'
    if record['phase'] == 'prepared' and guid == record['guid']: return 'remove'
    return 'block'


class RasOwnershipJournal:
    def __init__(self, backend):
        self._backend = backend
        self._lock = threading.RLock()
        self._poisoned = False
        raw = backend.read()
        self._entries = {} if raw is None else _decode(raw)

    def entries(self):
        with self._lock:
            self._healthy()
            return {slug: dict(record) for slug, record in self._entries.items()}

    def _healthy(self):
        if self._poisoned: raise RuntimeError('RAS journal commit uncertain; restart required')

    def _commit(self, entries):
        raw = _encode(entries)
        try: self._backend.write_durable(raw)
        except BaseException:
            self._poisoned = True
            raise
        self._entries = entries

    def reserve(self, slug, *, available):
        from .service_runtime import valid_network_id
        if not valid_network_id(slug) or not callable(available): raise ValueError('invalid RAS reservation')
        with self._lock:
            self._healthy()
            if slug in self._entries or len(self._entries) >= 8: raise RuntimeError('RAS reservation unavailable')
            for _ in range(10):
                name = 'cslv-' + secrets.token_hex(10)
                if all(record['name'] != name for record in self._entries.values()) and available(name) is True: break
            else: raise RuntimeError('RAS name unavailable')
            entries = dict(self._entries)
            entries[slug] = {'name': name, 'phase': 'reserved', 'guid': None}
            self._commit(entries)
            return name

    def _transition(self, slug, name, expected, phase, guid=None):
        with self._lock:
            self._healthy()
            old = self._entries.get(slug)
            if old is None or old['name'] != name or old['phase'] != expected:
                raise RuntimeError('RAS journal transition mismatch')
            if phase in ('prepared', 'dialing'):
                guid = _guid(guid if guid is not None else old['guid'])
            else:
                guid = None
            entries = dict(self._entries)
            entries[slug] = {'name': name, 'phase': phase, 'guid': guid}
            self._commit(entries)

    def begin_create(self, slug, name): self._transition(slug, name, 'reserved', 'creating')
    def created(self, slug, name, guid): self._transition(slug, name, 'creating', 'prepared', guid)
    def begin_dial(self, slug, name): self._transition(slug, name, 'prepared', 'dialing')
    def stopped(self, slug, name, *, verified_closed):
        # The live session must prove RasHangUp completion and invalidation.
        # A post-crash absence from RasEnumConnections is NOT such proof.
        if not callable(verified_closed): raise ValueError('invalid RAS closure proof')
        with self._lock:
            self._healthy()
            record = self._entries.get(slug)
            if record is None or record['name'] != name or record['phase'] != 'dialing':
                raise RuntimeError('RAS journal transition mismatch')
            if verified_closed(name, record['guid']) is not True:
                raise RuntimeError('RAS closure not proven')
            self._transition(slug, name, 'dialing', 'prepared')

    def release_if_absent(self, slug, name, *, absent):
        if not callable(absent): raise ValueError('invalid RAS observation')
        with self._lock:
            self._healthy()
            old = self._entries.get(slug)
            if old is None or old['name'] != name or old['phase'] not in ('reserved', 'prepared'):
                raise RuntimeError('RAS ownership cannot be released')
            if absent(name) is not True: raise RuntimeError('RAS profile not proven absent')
            entries = dict(self._entries); del entries[slug]
            self._commit(entries)


class WindowsRasJournalBackend(WindowsRegistryBackend):
    def __init__(self, path=PATH): super().__init__(path=path)

    def read(self):
        try: raw, kind = self._winreg.QueryValueEx(self._key, VALUE)
        except FileNotFoundError: return None
        if kind != self._winreg.REG_BINARY: raise ValueError('invalid RAS ownership value')
        _decode(raw)
        return raw

    def write_durable(self, raw):
        _decode(raw)
        self._winreg.SetValueEx(self._key, VALUE, 0, self._winreg.REG_BINARY, raw)
        self._winreg.FlushKey(self._key)


def require_no_ras_ownership(backend_factory=WindowsRasJournalBackend):
    """Prevent a different runtime from ignoring unresolved RAS resources.

    Caller holds the core lease. Unknown/corrupt journal state raises; this is
    not a proof that an unjournaled, third-party VPN is absent.
    """
    backend = backend_factory()
    try:
        if RasOwnershipJournal(backend).entries():
            raise RuntimeError('RAS ownership requires recovery')
    finally:
        backend.close()
