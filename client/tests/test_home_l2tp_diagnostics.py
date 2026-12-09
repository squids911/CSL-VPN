"""Sanitization and aggregation tests; no event log or registry is touched."""
import importlib.util
from pathlib import Path

import pytest

path = Path(__file__).resolve().parents[2] / 'scripts' / 'smoke_home_l2tp_diagnostics.py'
spec = importlib.util.spec_from_file_location('home_l2tp_diagnostics', path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_failed_dial_reports_only_numeric_code():
    strings = ('{53F1A9EE-0000-0000-0000-000000000000}', 'HOME\\private-user',
               'private-network-name', '789')
    assert mod.summarize_record(20227, 2, strings) == ('dial-failed', 'error', '789')


def test_unknown_and_unparsed_codes_are_not_echoed():
    assert mod.summarize_record(20227, 2, ('x', 'y', 'z', 'private-code')) == \
        ('dial-failed-unparsed', 'error', 'unknown')
    assert mod.summarize_record(20227, 2, ('x', 'y', 'z', '31337')) == \
        ('dial-failed', 'error', 'other')
    assert mod.summarize_record(20222, 4, ('x', 'y', 'z', '4')) == ('dial-attempt', 'information', 'unknown')


def test_other_ids_and_levels_are_mapped_to_fixed_names():
    assert mod.summarize_record(12345, 9, ()) == ('other', 'other', 'unknown')
    assert mod.summarize_record(20226, 3, ()) == ('link-established', 'warning', 'unknown')


def test_invalid_records_are_rejected():
    for bad in [(None, 2, ()), (20227, '2', ()), (20227, 2, ['a'])]:
        with pytest.raises(ValueError):
            mod.summarize_record(*bad)
    with pytest.raises(ValueError):
        mod.summarize_events([(20227, 2, ())] * (mod._MAX_RECORDS + 1))
    with pytest.raises(ValueError):
        mod.summarize_events('not-a-list')


def test_summary_is_sorted_counts_only():
    summary = mod.summarize_events([
        (20227, 2, ('a', 'b', 'c', '691')),
        (20227, 2, ('a', 'b', 'c', '691')),
        (20222, 4, ('a', 'b', 'c', 'd')),
        (20227, 2, ('a', 'b', 'c', '809')),
    ])
    assert summary == (('dial-attempt/information/code=unknown', 1),
                       ('dial-failed/error/code=691', 2),
                       ('dial-failed/error/code=809', 1))
    assert 'private-user' not in str(summary)


def test_host_bit_values_are_reported_without_writing():
    assert mod.read_host_bit(lambda: 2) == '2'
    assert mod.read_host_bit(lambda: 1) == '1'
    assert mod.read_host_bit(lambda: 0) == '0'
    assert mod.read_host_bit(lambda: None) == 'absent(0)'
    assert mod.read_host_bit(lambda: 7) == 'other'

    def denied():
        raise PermissionError('private-path')
    assert mod.read_host_bit(denied) == 'unavailable'


def test_main_refuses_non_windows_and_bad_arguments(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(mod, 'os', SimpleNamespace(name='posix'))
    assert mod.main([]) == 1
    monkeypatch.setattr(mod, 'os', SimpleNamespace(name='nt'))
    assert mod.main(['--limit', '0']) == 2
    assert mod.main(['--limit', '5000']) == 2
    assert mod.main(['--limit', 'x']) == 2
    assert mod.main(['unexpected']) == 2


def test_unreadable_log_never_claims_a_cause(monkeypatch, capsys):
    from types import SimpleNamespace
    monkeypatch.setattr(mod, 'os', SimpleNamespace(name='nt'))
    monkeypatch.setattr(mod, 'read_host_bit', lambda: 'absent(0)')

    def broken():
        raise OSError('private-path')
    monkeypatch.setattr(mod, '_windows_imports', broken)
    assert mod.main([]) == 1
    out = capsys.readouterr().out
    assert 'no L2TP conclusion' in out and 'private-path' not in out


def test_log_error_keeps_win32_number_only():
    error = mod._LogError('event log unavailable', 5)
    assert error.win32 == 5 and str(error) == 'event log unavailable'
    assert mod._LogError('x').win32 is None
