"""Fail-closed ownership policy before Windows GUI/CLI core creation."""
from cslvpn_client import cli
from cslvpn_client.service_presence import use_service_ui


def test_routing_uses_service_even_when_stopped_or_scm_inaccessible():
    assert use_service_ui(False, False, lambda: True) is False
    assert use_service_ui(False, True, lambda: False) is True
    assert use_service_ui(True, False, lambda: False) is False
    assert use_service_ui(True, False, lambda: True) is True
    def denied(): raise PermissionError('SCM denied')
    assert use_service_ui(True, False, denied) is True
    def broken(): raise RuntimeError('SCM unavailable')
    assert use_service_ui(True, False, broken) is True


def test_cli_does_not_load_profile_or_create_core_if_service_registered(monkeypatch, capsys):
    from cslvpn_client import service_presence, core_lease
    monkeypatch.setattr(cli, 'is_windows', lambda: True)
    monkeypatch.setattr(service_presence, 'service_registered', lambda: True)
    def forbidden(*_args, **_kwargs): raise AssertionError('local owner was started')
    monkeypatch.setattr(cli.ClientState, 'load', forbidden)
    monkeypatch.setattr(cli, 'ClientCore', forbidden)
    monkeypatch.setattr(core_lease, 'WindowsCoreLease', forbidden)
    assert cli.main(['connect']) == 2
    assert 'локальное ядро не запускается' in capsys.readouterr().err


def test_cli_fails_closed_on_scm_query_error(monkeypatch, capsys):
    from cslvpn_client import service_presence
    monkeypatch.setattr(cli, 'is_windows', lambda: True)
    def denied(): raise PermissionError('denied')
    monkeypatch.setattr(service_presence, 'service_registered', denied)
    def forbidden(*_args, **_kwargs): raise AssertionError('local profile was opened')
    monkeypatch.setattr(cli.ClientState, 'load', forbidden)
    assert cli.main(['status']) == 2
    assert 'владельца' in capsys.readouterr().err


def test_service_cli_status_uses_redacted_snapshot_and_never_creates_core(monkeypatch, capsys):
    from cslvpn_client import service_pipe, service_presence
    monkeypatch.setattr(cli, 'is_windows', lambda: True)
    monkeypatch.setattr(service_presence, 'service_registered', lambda: True)
    monkeypatch.setattr(service_pipe, 'query_status', lambda: {
        'service': 'running', 'capabilities': ['status', 'app_snapshot']})
    monkeypatch.setattr(service_pipe, 'query_application_snapshot', lambda: {
        'networks': [{'slug': 'office', 'name': 'Office', 'vpn_ip': '10.93.0.4',
                      'protocol': 'wireguard', 'agent_token': 'fake-secret'}],
        'truncated': False})
    def forbidden(*_args, **_kwargs): raise AssertionError('local owner was started')
    monkeypatch.setattr(cli.ClientState, 'load', forbidden)
    monkeypatch.setattr(cli, 'ClientCore', forbidden)
    assert cli.main(['--json', 'status']) == 0
    out = capsys.readouterr().out
    assert 'Office' in out and 'unknown' in out and 'fake-secret' not in out
    assert cli.main(['--server', 'https://wrong.example', 'status']) == 2


def test_service_cli_unavailable_never_falls_back(monkeypatch, capsys):
    from cslvpn_client import service_pipe, service_presence
    monkeypatch.setattr(cli, 'is_windows', lambda: True)
    monkeypatch.setattr(service_presence, 'service_registered', lambda: True)
    def unavailable(): raise OSError('fake-secret')
    monkeypatch.setattr(service_pipe, 'query_status', unavailable)
    def forbidden(*_args, **_kwargs): raise AssertionError('local profile was opened')
    monkeypatch.setattr(cli.ClientState, 'load', forbidden)
    assert cli.main(['status']) == 2
    out = capsys.readouterr().err
    assert 'локальное ядро не запускается' in out and 'fake-secret' not in out


def test_managed_service_core_releases_resources_on_pipe_failure(monkeypatch):
    import importlib.util
    from pathlib import Path
    import pytest
    from cslvpn_client import core_lease, service_profile, service_runtime

    path = Path(__file__).resolve().parents[2] / 'packaging' / 'windows' / 'service_launcher.py'
    spec = importlib.util.spec_from_file_location('test_service_launcher', path)
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    events = []
    class Lease:
        def __enter__(self): events.append('lock'); return self
        def __exit__(self, *_args): events.append('unlock')
    class Backend:
        def __init__(self, path): events.append(('backend', path))
        def close(self): events.append('backend-close')
    class Store:
        def __init__(self, backend, initial): events.append('store')
    class App:
        def __init__(self, store): events.append('core')
        def snapshot(self): return {}
        def close(self): events.append('core-close')
    def broken_pipe(*_args, **_kwargs):
        events.append('pipe')
        raise OSError('failed')
    monkeypatch.setattr(core_lease, 'WindowsCoreLease', Lease)
    monkeypatch.setattr(service_profile, 'WindowsProfileBackend', Backend)
    monkeypatch.setattr(service_profile, 'ServiceProfileStore', Store)
    monkeypatch.setattr(service_runtime, 'ServiceApplication', App)
    monkeypatch.setattr(launcher, 'run_pipe', broken_pipe)
    with pytest.raises(OSError):
        launcher.managed_core_worker(None, None, 'test-path')
    assert events == ['lock', ('backend', 'test-path'), 'store', 'core', 'pipe',
                      'core-close', 'backend-close', 'unlock']


def test_service_cli_discovers_through_pipe_with_no_local_core_or_extra_fields(monkeypatch, capsys):
    from cslvpn_client import service_pipe, service_presence
    monkeypatch.setattr(cli, 'is_windows', lambda: True)
    monkeypatch.setattr(service_presence, 'service_registered', lambda: True)
    monkeypatch.setattr(service_pipe, 'query_status', lambda: {'capabilities': ['start_discovery', 'discovery_status']})
    monkeypatch.setattr(service_pipe, 'start_service_discovery', lambda: 'a' * 32)
    monkeypatch.setattr(service_pipe, 'service_discovery_status', lambda _id: {'state': 'complete', 'result': {
        'networks': [{'slug': 'office', 'name': 'Office', 'cidr': '10.93.0.0/24',
                      'protocols': ['wireguard'], 'agent_token': 'fake-secret'}], 'truncated': False}})
    def forbidden(*_args, **_kwargs): raise AssertionError('local core accessed')
    monkeypatch.setattr(cli.ClientState, 'load', forbidden)
    monkeypatch.setattr(cli, 'ClientCore', forbidden)
    assert cli.main(['--json', 'networks']) == 0
    out = capsys.readouterr().out
    assert 'Office' in out and 'fake-secret' not in out


def test_service_cli_enrollment_success_and_uncertainty_never_fallback(monkeypatch, capsys):
    from cslvpn_client import service_pipe, service_presence
    monkeypatch.setattr(cli, 'is_windows', lambda: True)
    monkeypatch.setattr(service_presence, 'service_registered', lambda: True)
    monkeypatch.setattr(service_pipe, 'query_status', lambda: {'capabilities': [
        'start_enrollment', 'enrollment_status', 'enrollment_recovery']})
    monkeypatch.setattr(service_pipe, 'service_enrollment_recovery', lambda: {'state': 'clear'})
    monkeypatch.setattr(service_pipe, 'start_service_enrollment', lambda *_args: 'a' * 32)
    monkeypatch.setattr(service_pipe, 'service_enrollment_status', lambda _id: {'state': 'complete',
                        'result': {'outcome': 'complete'}})
    monkeypatch.setattr(service_pipe, 'query_application_snapshot', lambda: {'networks': [
        {'slug': 'office', 'name': 'Office', 'vpn_ip': '10.93.0.4', 'protocol': 'wireguard',
         'agent_token': 'fake-secret'}]})
    def forbidden(*_args, **_kwargs): raise AssertionError('local core accessed')
    monkeypatch.setattr(cli.ClientState, 'load', forbidden)
    monkeypatch.setattr(cli, 'ClientCore', forbidden)
    args = ['--json', 'enroll', '--network', 'office', '--password', 'fake-password']
    assert cli.main(args) == 0
    out = capsys.readouterr().out
    assert '10.93.0.4' in out and 'fake-secret' not in out and 'fake-password' not in out
    monkeypatch.setattr(service_pipe, 'service_enrollment_status', lambda _id: {'state': 'complete',
                        'result': {'outcome': 'recovery_required'}})
    assert cli.main(args) == 2
    err = capsys.readouterr().err
    assert 'Не повторяйте' in err and 'fake-password' not in err
    monkeypatch.setattr(service_pipe, 'service_enrollment_recovery', lambda: {'state': 'recovery_required'})
    assert cli.main(args) == 2
    assert 'заблокирован' in capsys.readouterr().err
    assert cli.main(['enroll', '--network', 'office', '--android']) == 2


def test_managed_modes_keep_enrollment_separate_from_reader_policy(monkeypatch):
    import importlib.util
    from pathlib import Path
    from cslvpn_client.service_profile import PROFILE_REG_PATH
    from cslvpn_client.service_enrollment import JOURNAL_PATH
    path = Path(__file__).resolve().parents[2] / 'packaging' / 'windows' / 'service_launcher.py'
    spec = importlib.util.spec_from_file_location('test_service_launcher_modes', path)
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    calls = []
    monkeypatch.setattr(launcher, 'managed_core_worker', lambda *args, **kwargs: calls.append((args, kwargs)))
    launcher.isolated_ci_worker('stop', 'ready')
    launcher.experimental_managed_worker('stop', 'ready')
    assert calls[0][0][2].endswith('CoreCIOnly')
    assert calls[0][0][3].endswith('EnrollmentCoreCIOnly')
    assert calls[0][1] == {'local_readers': True}
    assert calls[1] == (('stop', 'ready', PROFILE_REG_PATH, JOURNAL_PATH), {})


def test_experimental_wireguard_opens_ownership_journal_only_after_core_lease(monkeypatch):
    import importlib.util
    from pathlib import Path
    from cslvpn_client import service_tunnel_journal, service_wireguard_windows, service_ras_journal
    path = Path(__file__).resolve().parents[2] / 'packaging' / 'windows' / 'service_launcher.py'
    spec = importlib.util.spec_from_file_location('wireguard_launcher_test', path)
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    events = []
    class Backend:
        def __init__(self): events.append('journal-open')
        def read(self): return None
        def close(self): events.append('journal-close')
    monkeypatch.setattr(service_tunnel_journal, 'WindowsTunnelJournalBackend', Backend)
    monkeypatch.setattr(service_ras_journal, 'require_no_ras_ownership', lambda: events.append('ras-check'))
    monkeypatch.setattr(service_wireguard_windows, 'WindowsWireGuardPlatform', lambda: object())
    def managed(*args, **kwargs):
        events.append('lease-acquired')
        kwargs['tunnel_driver_factory'](lambda _: None)
        events.append('lease-released')
    monkeypatch.setattr(launcher, 'managed_core_worker', managed)
    launcher.experimental_wireguard_worker(None, None)
    assert events == ['lease-acquired', 'ras-check', 'journal-open', 'lease-released', 'journal-close']
