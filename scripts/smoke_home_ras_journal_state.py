"""Read-only view of the service RAS ownership journal, by phase only.

The journal lives in HKLM and belongs to the service, so a non-elevated user
cannot read it. That is expected and is reported as `denied`, never as "no
records". Only the fixed phase names are summarized: entry names, GUIDs,
endpoints and credentials never leave the machine.
"""
from __future__ import annotations

import os
import sys

# Fixed phase names from service_ras_journal; anything else is `other`.
_PHASES = frozenset(('reserved', 'creating', 'created', 'prepared', 'dialing', 'stopped'))
_READY, _BUSY, _DENIED, _ABSENT, _CORRUPT, _UNKNOWN = (
    'read', 'busy', 'denied', 'absent', 'unexpected-format', 'unavailable')


def summarize_journal(raw, decode):
    """Return (status, {phase: count}) from the stored bytes.

    `decode` is injected so this module never imports the service runtime.
    """
    if raw is None:
        return _ABSENT, {}
    if type(raw) is not bytes:
        raise ValueError('invalid journal value')
    try:
        entries = decode(raw)
    except (ValueError, KeyError, TypeError):
        return _CORRUPT, {}
    if type(entries) is not dict or len(entries) > 8:
        raise ValueError('invalid journal entries')
    counts = {}
    for record in entries.values():
        phase = record.get('phase') if isinstance(record, dict) else None
        name = phase if type(phase) is str and phase in _PHASES else 'other'
        counts[name] = counts.get(name, 0) + 1
    return _READY, counts


def read_value(read_raw):
    """Classify a read call without leaking any exception text."""
    try:
        return _READY, read_raw()
    except PermissionError:
        return _DENIED, b''
    except OSError as error:
        if getattr(error, 'winerror', None) == 5:
            return _DENIED, b''
        if getattr(error, 'winerror', None) == 32:
            return _BUSY, b''
        return _UNKNOWN, b''


def main(read_raw=None):
    if os.name != 'nt':
        print('::error::HOME journal check requires Windows', flush=True)
        return 1
    if read_raw is None:
        def read_raw():
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r'SOFTWARE\CSL\VPN-Service\RasOwnership', 0,
                                winreg.KEY_QUERY_VALUE) as key:
                value, kind = winreg.QueryValueEx(key, 'OwnershipV1')
            if kind != winreg.REG_BINARY:
                raise ValueError('unexpected value type')
            return value
    status, raw = read_value(read_raw)
    if status == _UNKNOWN:
        # A missing key raises FileNotFoundError, which is handled below.
        status = _ABSENT
    if status == _DENIED:
        print('::notice::HOME RAS ownership journal: denied for this account (service-owned)', flush=True)
        return 0
    if status == _BUSY:
        print('::notice::HOME RAS ownership journal: busy', flush=True)
        return 0
    try:
        sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1] / 'client'))
        from cslvpn_client.service_ras_journal import _decode
    except (ImportError, AttributeError):
        print('::notice::HOME RAS ownership journal: decoder unavailable', flush=True)
        return 0
    try:
        state, counts = summarize_journal(raw, _decode)
    except ValueError:
        print('::notice::HOME RAS ownership journal: unexpected-format', flush=True)
        return 0
    text = ','.join(f'{name}:{counts[name]}' for name in sorted(counts)) or 'none'
    print(f'::notice::HOME RAS ownership journal: {state}; phases={text}', flush=True)
    print('::warning::Journal state only; no dial, cleanup or ownership was proven.', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
