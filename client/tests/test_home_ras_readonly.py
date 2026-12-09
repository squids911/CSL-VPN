"""State classification tests; no RAS API is called."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

path = Path(__file__).resolve().parents[2] / 'scripts' / 'smoke_home_ras_readonly.py'
spec = importlib.util.spec_from_file_location('home_ras_readonly', path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def entries(*handles):
    return [SimpleNamespace(handle=handle) for handle in handles]


def test_states_are_counted_and_handles_never_returned():
    states = {10: 0x2000, 11: 0x2001, 12: 800}
    result = mod.classify_connections(entries(10, 10, 11, 12), states.__getitem__)
    assert result == (('connected', 2), ('disconnected', 1), ('other', 1))
    assert '10' not in str(result)


def test_null_handle_is_its_own_category():
    assert mod.classify_connections(entries(0), lambda h: 0x2000) == (('null-handle', 1),)


def test_unqueryable_handle_is_unknown_not_a_connection():
    def broken(handle):
        raise OSError(6)
    assert mod.classify_connections(entries(5), broken) == (('unknown', 1),)


def test_invalid_input_is_rejected():
    with pytest.raises(ValueError):
        mod.classify_connections('nope', lambda h: 0)
    with pytest.raises(ValueError):
        mod.classify_connections(entries(1) * 1025, lambda h: 0)
