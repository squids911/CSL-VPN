"""Contract test against actual server renderers, without network or mutations."""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'server'))
from cslvpn.protocols import SoftEtherAdapter, NativeL2TPAdapter
from cslvpn_client.service_l2tp_config import parse_l2tp_config
from cslvpn_client.service_sstp_config import parse_sstp_config
from cslvpn_client.service_openvpn_config import parse_openvpn_config
from cslvpn_client.service_softether_config import parse_softether_config


def test_service_parsers_accept_server_generated_templates(monkeypatch):
    adapter = SoftEtherAdapter.__new__(SoftEtherAdapter)
    adapter.hub = 'CSL_TEST'
    # Syntax fixture only: certificate authenticity requires integration tests.
    monkeypatch.setattr(adapter, 'server_cert_pem', lambda: '-----BEGIN CERTIFICATE-----\nQUJDRA==\n-----END CERTIFICATE-----')
    common = dict(host='v.csl.by', username='u12345678', password='fake_password', psk='fake_psk')
    def profile(protocol, config):
        return SimpleNamespace(enrolled=True, protocol=protocol, office_mode=False,
            configs={protocol: {'config': config}}, vpn_ip='10.93.0.4', network_cidr='10.93.0.0/24', extra_routes='')
    for protocol, port, parser in (
        ('softether-sstp', 4443, parse_sstp_config),
        ('softether-l2tp', 1701, parse_l2tp_config),
        ('softether-openvpn', 1194, parse_openvpn_config),
        ('softether-udp', 5555, parse_softether_config),
    ):
        text = adapter.render_client_profile(protocol=protocol, port=port, **common)
        parsed = parser(profile(protocol, text))
        assert parsed.routes == ('10.93.0.0/24',)
        assert 'fake_password' not in repr(parsed)
    native = NativeL2TPAdapter.__new__(NativeL2TPAdapter)
    native.slug = 'test'
    native_config = native.render_client_profile(**common)
    assert parse_l2tp_config(profile('l2tp-ipsec', native_config)).username == 'u12345678'
