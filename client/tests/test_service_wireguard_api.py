from types import SimpleNamespace
import pytest

from cslvpn_client.api import ApiError
from cslvpn_client.service_tunnels import AuthorizationRejected, PermanentTunnelError
from cslvpn_client.service_wireguard_api import WireGuardAccess
from cslvpn_client import service_wireguard_api


@pytest.fixture
def access(monkeypatch):
    profile = SimpleNamespace(agent_token='fake-secret', member_id=42, vpn_ip='10.93.0.4')
    class Api:
        response = {'member_id': 42, 'vpn_ip': '10.93.0.4'}
        failure = None
        beats = []
        def me(self, token):
            assert token == 'fake-secret'
            if self.failure: raise self.failure
            return self.response
        def heartbeat(self, *args, **kwargs):
            self.beats.append((args, kwargs))
            if self.failure: raise self.failure
    api = Api()
    monkeypatch.setattr(service_wireguard_api, '_service_api', lambda *_args, **_kw: api)
    return WireGuardAccess(lambda _: ('https://example.test', profile)), api


def test_check_allows_offline_but_not_explicit_denial(access):
    checker, api = access
    checker.check('office')
    api.failure = ApiError('offline', 0)
    checker.check('office')
    for code in (401, 403, 404):
        api.failure = ApiError('fake-secret', code)
        with pytest.raises(AuthorizationRejected) as exc: checker.check('office')
        assert 'fake-secret' not in str(exc.value)
        with pytest.raises(AuthorizationRejected): checker.heartbeat('office')


def test_check_fails_closed_on_identity_mismatch_and_heartbeat(access):
    checker, api = access
    checker.heartbeat('office')
    assert api.beats[0][0][1:] == (42, 0, 0)
    api.response = {'member_id': 99, 'vpn_ip': '10.93.0.4'}
    with pytest.raises(PermanentTunnelError): checker.check('office')


def test_heartbeat_reports_wireguard_only(monkeypatch):
    from cslvpn_client.service_wireguard_api import TunnelAccess
    profile = SimpleNamespace(agent_token='token', member_id=42, vpn_ip='10.93.0.4')
    beats = []
    class Api:
        def heartbeat(self, *args, **kwargs): beats.append(kwargs)
    monkeypatch.setattr(service_wireguard_api, '_service_api', lambda *_args, **_kw: Api())
    TunnelAccess(lambda _: ('https://example.test', profile), protocol='wireguard').heartbeat('office')
    assert beats[-1]['protocol'] == 'wireguard'
    # Удалённые протоколы отвергаются до отправки чего-либо на сервер.
    for dead in ('l2tp-ipsec', 'softether-l2tp', 'softether-sstp', 'unsupported'):
        with pytest.raises(ValueError):
            TunnelAccess(lambda _: None, protocol=dead)
