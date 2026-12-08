"""Portable non-secret application flags only; never serialize profiles/keys.

Import is a preview until the user explicitly saves through the service UI.
Unknown fields and duplicate JSON keys are rejected rather than silently lost.
"""
import json

_MAX_BYTES = 1024
_FIELDS = frozenset({'auto_connect', 'auto_reconnect'})


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate field')
        result[key] = value
    return result


def _valid(settings):
    return (type(settings) is dict and set(settings) == _FIELDS
            and all(type(value) is bool for value in settings.values()))


def encode_preferences(settings):
    if not _valid(settings):
        raise ValueError('invalid preferences')
    return (json.dumps({'format': 'cslvpn-preferences', 'version': 1, 'settings': settings},
                       ensure_ascii=True, indent=2) + '\n').encode('utf-8')


def decode_preferences(raw):
    try:
        if type(raw) is not bytes or len(raw) > _MAX_BYTES:
            raise ValueError()
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if (type(data) is not dict or set(data) != {'format', 'version', 'settings'}
                or data['format'] != 'cslvpn-preferences' or type(data['version']) is not int
                or data['version'] != 1 or not _valid(data['settings'])):
            raise ValueError()
        return dict(data['settings'])
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise ValueError('invalid preferences file') from None
