"""Offline candidate preflight only; not an import or authenticity check."""
import base64
import json
from dataclasses import asdict

import pytest

from cslvpn_client.service_legacy_migration import prepare_legacy_candidate
from cslvpn_client.service_legacy_preflight import preflight_candidate
from cslvpn_client.settings import ClientState, NetworkProfile

KEY = base64.b64encode(bytes(range(32))).decode()
WG = f'''[Interface]
PrivateKey = {KEY}
Address = 10.93.0.3/32
[Peer]
PublicKey = {KEY}
AllowedIPs = 10.93.0.0/24
Endpoint = vpn.example.test:51821
'''
L2TP = '''[L2TP]
Server=vpn.example.test
Username=test
Password=test-secret
PreSharedKey=test-key
'''
SSTP = '''[SSTP]
Server=vpn.example.test:443
Username=test
Password=test-secret
Hub=testhub
TLSVerify=1
'''


def candidate(protocol='wireguard', config=None, server='https://vpn.example.test', **overrides):
    if config is None:
        config = {'wireguard': WG, 'l2tp-ipsec': L2TP, 'softether-l2tp': L2TP,
                  'softether-sstp': SSTP}.get(protocol, 'not supported')
    state = ClientState(server=server)
    state.networks['home'] = NetworkProfile(slug='home', member_id=5, agent_token='private-token',
        vpn_ip='10.93.0.3', network_cidr='10.93.0.0/24', protocol=protocol,
        configs={protocol: {'config': config}}, **overrides)
    return prepare_legacy_candidate(json.dumps(asdict(state)).encode())


@pytest.mark.parametrize('protocol', ['wireguard', 'l2tp-ipsec', 'softether-l2tp', 'softether-sstp'])
def test_supported_profiles_pass_offline_preflight(protocol):
    item = candidate(protocol)
    assert preflight_candidate(item, expected_server='https://vpn.example.test') is None
    assert item.copy_state().networks['home'].agent_token == 'private-token'


@pytest.mark.parametrize('bad', [
    'http://vpn.example.test', 'https://user:secret@vpn.example.test',
    'https://vpn.example.test/evil', 'https://vpn.example.test?token=secret',
    'https://vpn.example.test#secret', 'https://vpn.example.test:0',
    'https://vpn.example.test:99999', 'https://vpn.example.test\\@evil',
    'https://vpn.example.test\n.evil', 'https://v%70n.example.test',
])
def test_bad_server_rejected_without_disclosing_value(bad):
    with pytest.raises(ValueError) as error:
        preflight_candidate(candidate(server=bad), expected_server=bad)
    assert bad not in str(error.value) and 'secret' not in str(error.value)


def test_trusted_server_must_be_exact_match_and_cannot_come_from_candidate():
    item = candidate(server='https://attacker.example.test')
    with pytest.raises(ValueError):
        preflight_candidate(item, expected_server='https://vpn.example.test')
    # Equality alone is not authentication: a matching but attacker-chosen URL
    # still passes these syntax checks. Callers MUST establish provenance.
    preflight_candidate(item, expected_server='https://attacker.example.test')


@pytest.mark.parametrize('protocol, config', [
    ('wireguard', WG + '\nPostUp = execute-secret'),
    ('wireguard', WG.replace('10.93.0.0/24', '0.0.0.0/0')),
    ('l2tp-ipsec', L2TP + '\nPreUp=execute-secret'),
    ('softether-sstp', SSTP.replace('TLSVerify=1', 'TLSVerify=0')),
    ('softether-openvpn', 'any-config'),
])
def test_reject_unsafe_or_unsupported_current_protocol_without_leaking(protocol, config):
    with pytest.raises(ValueError) as error:
        preflight_candidate(candidate(protocol=protocol, config=config), expected_server='https://vpn.example.test')
    assert 'secret' not in str(error.value) and KEY not in str(error.value)


def test_partial_enrollment_is_not_discarded():
    state = ClientState(server='https://vpn.example.test')
    state.networks['home'] = NetworkProfile(slug='home', member_id=5, agent_token='')
    item = prepare_legacy_candidate(json.dumps(asdict(state)).encode())
    with pytest.raises(ValueError):
        preflight_candidate(item, expected_server=state.server)


def test_preflight_rejects_foreign_object_without_reading_it():
    class Malicious:
        def copy_state(self): pytest.fail('called foreign candidate')
    with pytest.raises(ValueError):
        preflight_candidate(Malicious(), expected_server='https://vpn.example.test')
