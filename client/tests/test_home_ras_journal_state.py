"""Journal summarization tests; no registry access."""
import importlib.util
from pathlib import Path

import pytest

path = Path(__file__).resolve().parents[2] / 'scripts' / 'smoke_home_ras_journal_state.py'
spec = importlib.util.spec_from_file_location('home_ras_journal_state', path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def decode(raw):
    import json
    return json.loads(raw)


GUID = '0F8A1C9E-1111-2222-3333-444455556666'


def test_phases_are_counted_without_names():
    raw = ('{"version":1,"entries":{'
           '"net-a":{"name":"cslv-0123456789abcdef0123","guid":"' + GUID + '","phase":"dialing"},'
           '"net-b":{"name":"cslv-0123456789abcdef0124","guid":null,"phase":"stopped"}}}').encode()

    def decode(raw_bytes):
        import json
        return json.loads(raw_bytes)['entries']
    assert mod.summarize_journal(raw, decode) == ('read', {'dialing': 1, 'stopped': 1})


def test_absent_and_corrupt_are_distinct_from_empty():
    assert mod.summarize_journal(None, decode) == ('absent', {})
    assert mod.summarize_journal(b'not-json', decode) == ('unexpected-format', {})
    with pytest.raises(ValueError):
        mod.summarize_journal('text', decode)


def test_denied_and_busy_are_categories():
    def denied():
        raise PermissionError('private path')
    assert mod.read_value(denied)[0] == 'denied'

    def locked():
        error = OSError('locked')
        error.winerror = 32
        raise error
    assert mod.read_value(locked)[0] == 'busy'
