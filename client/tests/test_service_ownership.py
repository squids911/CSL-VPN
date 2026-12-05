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
    assert cli.main(['status']) == 2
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
