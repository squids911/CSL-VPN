"""Experimental durable pause policy; intentionally not wired into service.

Backend must atomically persist and flush bytes, protected from unprivileged
writes. Clock must return a verified per-boot identity and monotonic ticks in
milliseconds, including sleep; no production Windows boot identity is provided.
An ambiguous clock, changed boot during timed pause or uncertain write is never
permission to resume. The caller must enforce initial pause *before* starting
any tunnel workers and serialize every change. This module alone cannot offer
safe user-facing pause or guarantee crash recovery.
"""
from __future__ import annotations

import json
import re
import threading

_BOOT = re.compile(r'[0-9a-f]{32}\Z')
_MAX_TICKS = (1 << 63) - 1
_DURATION_MS = 15 * 60 * 1000


def _sample(value):
    if (type(value) is not tuple or len(value) != 2 or type(value[0]) is not str
            or not _BOOT.fullmatch(value[0]) or type(value[1]) is not int
            or not 0 <= value[1] <= _MAX_TICKS):
        raise ValueError('invalid boot clock')
    return value


def _validate(value):
    if type(value) is not dict or set(value) != {'version', 'mode', 'boot', 'started', 'deadline'}:
        raise ValueError('invalid pause record')
    mode = value['mode']
    if (type(value['version']) is not int or value['version'] != 1
            or type(mode) is not str or mode not in ('timed', 'until_boot')):
        raise ValueError('invalid pause record')
    _sample((value['boot'], value['started']))
    deadline = value['deadline']
    if mode == 'timed':
        if (type(deadline) is not int or deadline > _MAX_TICKS
                or deadline != value['started'] + _DURATION_MS):
            raise ValueError('invalid pause record')
    elif deadline is not None:
        raise ValueError('invalid pause record')
    return dict(value)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError('duplicate field')
        result[key] = value
    return result


def _decode(raw):
    try:
        if type(raw) is not bytes or not raw or len(raw) > 512:
            raise ValueError()
        data = json.loads(raw.decode('ascii'), object_pairs_hook=_unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if data is None:
            return None
        return _validate(data)
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise ValueError('invalid pause record') from None


def _encode(record):
    if record is not None:
        record = _validate(record)
    return json.dumps(record, separators=(',', ':'), sort_keys=True).encode('ascii')


class PauseJournal:
    """Fail-closed intent store; caller owns clock, scheduling and controller."""
    def __init__(self, backend):
        self._backend = backend
        self._lock = threading.RLock()
        self._poisoned = False
        raw = backend.read()
        self._record = None if raw is None else _decode(raw)

    def _commit(self, record):
        try:
            self._backend.write_durable(_encode(record))
        except BaseException:
            self._poisoned = True
            raise RuntimeError('pause persistence outcome unknown') from None
        self._record = record

    def status(self, sample):
        """Return clear, paused, expired or unknown; no writes/side effects."""
        with self._lock:
            if self._poisoned:
                return 'unknown'
            if self._record is None:
                return 'clear'
            try:
                boot, ticks = _sample(sample)
            except ValueError:
                return 'unknown'
            record = self._record
            if boot != record['boot']:
                return 'expired' if record['mode'] == 'until_boot' else 'unknown'
            if ticks < record['started']:
                return 'unknown'
            if record['mode'] == 'timed' and ticks >= record['deadline']:
                return 'expired'
            return 'paused'

    def pause(self, mode, sample):
        with self._lock:
            if self._poisoned: raise RuntimeError('pause persistence outcome unknown')
            if type(mode) is not str or mode not in ('timed', 'until_boot'):
                raise ValueError('invalid pause mode')
            boot, ticks = _sample(sample)
            if mode == 'timed' and ticks > _MAX_TICKS - _DURATION_MS:
                raise ValueError('invalid boot clock')
            record = {'version': 1, 'mode': mode, 'boot': boot, 'started': ticks,
                      'deadline': ticks + _DURATION_MS if mode == 'timed' else None}
            self._commit(record)

    def resume_explicitly(self):
        """Durably clear intent after a privileged explicit resume request."""
        with self._lock:
            if self._poisoned: raise RuntimeError('pause persistence outcome unknown')
            if self._record is not None:
                self._commit(None)

    def clear_if_expired(self, sample):
        """Do not clear on unknown clock, inconsistent boot or prior failure."""
        with self._lock:
            if self.status(sample) != 'expired':
                return False
            self._commit(None)
            return True
