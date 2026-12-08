"""Unit tests for diagnostics in the disposable Windows RAS smoke, not real RAS."""
import importlib.util
import sys
import types
from pathlib import Path

import pytest


@pytest.fixture
def smoke(monkeypatch):
    registry = types.ModuleType('winreg')
    registry.HKEY_LOCAL_MACHINE = 1
    registry.KEY_READ = 2
    registry.KEY_WOW64_64KEY = 4
    registry.OpenKey = lambda *args: (_ for _ in ()).throw(OSError('secret registry details'))
    monkeypatch.setitem(sys.modules, 'winreg', registry)
    path = Path(__file__).resolve().parents[2] / 'scripts' / 'smoke_service_l2tp_app.py'
    spec = importlib.util.spec_from_file_location('ci_ras_smoke_diagnostics_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, registry


def test_each_fixed_wait_phase_reports_timeout_without_leaking(smoke, monkeypatch, capsys):
    module, registry = smoke
    monkeypatch.setattr(module, 'statuses', lambda: {
        'native': {'state': 'blocked'},
        'soft': {'state': 'private-token-not-a-state'},
        'sstp': {'state': ['unexpected']},
    })
    for phase in sorted(module.PHASES):
        with pytest.raises(AssertionError, match=phase):
            module.wait(lambda: False, phase, seconds=0)
    out = capsys.readouterr().out
    assert out.count('CI L2TP timeout phase:') == len(module.PHASES)
    assert 'native blocked' in out and 'soft unknown' in out and 'sstp unknown' in out
    assert 'private-token' not in out and 'secret registry details' not in out


def test_report_accepts_only_fixed_numeric_registry_fields(smoke, monkeypatch, capsys):
    module, registry = smoke
    class Key:
        def __enter__(self): return self
        def __exit__(self, *args): pass
    monkeypatch.setattr(module, 'statuses', lambda: {})
    registry.OpenKey = lambda *args: Key()
    def query(key, name):
        values = {'Attempt-native': 1, 'Attempt-soft': 'secret', 'SstpRasReason': 42,
                  'SstpRasHandle': -1, 'SstpRasRawStatus': True}
        if name not in values: raise FileNotFoundError()
        return values[name], 0
    registry.QueryValueEx = query
    module.report_timeout('disconnect')
    out = capsys.readouterr().out
    assert 'Attempt-native 1' in out and 'SstpRasReason 42' in out
    assert 'secret' not in out and 'SstpRasHandle' not in out and 'SstpRasRawStatus' not in out


def test_all_numeric_fields_fit_within_github_notice_limit(smoke, monkeypatch, capsys):
    module, registry = smoke
    class Key:
        def __enter__(self): return self
        def __exit__(self, *args): pass
    monkeypatch.setattr(module, 'statuses', lambda: {s: {'state': 'disconnecting'} for s in module.SLUGS})
    registry.OpenKey = lambda *args: Key()
    registry.QueryValueEx = lambda key, name: (17, 0)
    module.report_timeout('disconnect')
    out = capsys.readouterr().out
    assert out.count('::notice::') <= 10
    assert all(f'{field} 17' in out for field in module.RAS_FIELDS)


def test_disconnected_keeps_uncertain_cleanup_blocked(smoke):
    module, _ = smoke
    states = {'native': {'state': 'error', 'desired': False},
              'soft': {'state': 'idle', 'desired': False},
              'sstp': {'state': 'blocked', 'desired': False}}
    assert module.disconnected(states)
    for phase in ('connecting', 'connected', 'disconnecting', 'cleanup', 'retrying'):
        states['sstp']['state'] = phase
        assert not module.disconnected(states)
    states['sstp'] = {'state': 'idle', 'desired': True}
    assert not module.disconnected(states)
    del states['sstp']
    assert not module.disconnected(states)


def test_rejects_dynamic_phase_before_printing(smoke, capsys):
    module, _ = smoke
    with pytest.raises(ValueError): module.wait(lambda: False, 'secret-phase', seconds=0)
    assert 'secret' not in capsys.readouterr().out
