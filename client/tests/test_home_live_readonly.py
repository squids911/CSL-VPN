"""Sanitization and failure tests; IPC is faked, no real connection."""
import importlib.util
from pathlib import Path

import pytest

path = Path(__file__).resolve().parents[2] / 'scripts' / 'smoke_home_live_readonly.py'
spec = importlib.util.spec_from_file_location('home_live_readonly', path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def status():
    return {'service': 'running', 'capabilities': ['status', 'app_snapshot']}


def test_summary_contains_only_fixed_states_and_counts():
    snapshot = {'networks': [{'name': 'private-name', 'vpn_ip': '10.0.0.2', 'protocol': 'l2tp-ipsec',
                 'tunnel': {'state': 'connected'}, 'secret': 'fake-secret'},
                {'tunnel': {'state': 'private-unknown-state'}, 'protocol': 'private-protocol'}],
                'truncated': False}
    result = mod.summarize(status, lambda: snapshot)
    assert result == (2, (('connected', 1), ('unknown', 1)), (('l2tp-ipsec', 1), ('unknown', 1)), False)
    assert 'private' not in str(result) and '10.0.0.2' not in str(result) and 'fake-secret' not in str(result)


def test_missing_protocol_is_counted_as_unknown_not_a_diagnosis(monkeypatch, capsys):
    from types import SimpleNamespace
    monkeypatch.setattr(mod, 'os', SimpleNamespace(name='nt'))
    monkeypatch.setattr(mod, 'query_status', status)
    monkeypatch.setattr(mod, 'query_application_snapshot',
                        lambda: {'networks': [{'tunnel': {'state': 'connecting'}}]})
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert 'protocols=unknown:1' in out and 'states=connecting:1' in out
    assert 'handshake, route' in out


def test_rejects_unavailable_status_malformed_or_oversized_snapshot():
    with pytest.raises(ValueError): mod.summarize(lambda: {'service': 'stopped'}, lambda: {})
    with pytest.raises(ValueError): mod.summarize(status, lambda: {'networks': [{}] * 9})
    with pytest.raises(ValueError): mod.summarize(status, lambda: {'networks': ['secret']})
    with pytest.raises(ValueError): mod.summarize(status, lambda: {'networks': None})


def test_unknown_status_is_not_a_network_failure_diagnosis(monkeypatch, capsys):
    from types import SimpleNamespace
    monkeypatch.setattr(mod, 'os', SimpleNamespace(name='nt'))
    def unavailable():
        raise OSError('private-secret-error')
    monkeypatch.setattr(mod, 'query_status', unavailable)
    assert mod.main() == 1
    out = capsys.readouterr().out
    assert 'IPC unavailable or read denied' in out and 'private-secret' not in out
