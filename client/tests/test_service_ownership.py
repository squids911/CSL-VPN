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
        'service': 'running', 'capabilities': ['get_app_settings']})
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
