"""Test preflight enumeration bounds with fake native calls (not real RAS)."""
import ctypes as c
import importlib.util
from pathlib import Path

import pytest

path = Path(__file__).resolve().parents[2] / 'scripts' / 'smoke_home_ras_readonly.py'
spec = importlib.util.spec_from_file_location('home_ras_readonly', path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_success_and_resize():
    calls = []
    def fake(entries, size, count):
        calls.append(len(entries))
        assert entries[0].size == c.sizeof(mod.RasConn)
        if len(entries) == 1:
            c.cast(size, c.POINTER(mod.U32))[0] = c.sizeof(mod.RasConn) * 3
            return 603
        c.cast(count, c.POINTER(mod.U32))[0] = 3
        return 0
    assert mod.count_connections(fake) == 3
    assert calls == [1, 3]


def test_invalid_and_failed_results_are_not_zero():
    def bad_count(entries, size, count):
        c.cast(count, c.POINTER(mod.U32))[0] = 2
        return 0
    with pytest.raises(ValueError): mod.count_connections(bad_count)
    with pytest.raises(OSError): mod.count_connections(lambda *_: 5)
    with pytest.raises(OSError): mod.count_connections(lambda *_: 603)


def test_excessive_required_buffer_is_rejected():
    def too_large(entries, size, count):
        c.cast(size, c.POINTER(mod.U32))[0] = c.sizeof(mod.RasConn) * 1025
        return 603
    with pytest.raises(ValueError): mod.count_connections(too_large)
