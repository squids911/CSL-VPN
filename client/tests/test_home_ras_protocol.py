"""Private request validation only; no actual pipe or VPN access."""
import json

import pytest

from cslvpn_client.service_home_ras_protocol import parse_request, StartRequest
from cslvpn_client.service_l2tp_config import parse_l2tp_config
from cslvpn_client.service_protocol import MAX_MESSAGE


def request(**changes):
    value = {'version': 1, 'method': 'start', 'server': 'vpn.example', 'username': 'fake@hub',
             'password': 'fake-password', 'psk': 'fake-psk', 'network_cidr': '10.23.45.0/24',
             'vpn_ip': '10.23.45.2'}
    value.update(changes)
    return json.dumps(value).encode('utf-8')


def test_request_is_in_memory_only_and_repr_never_contains_values():
    method, req = parse_request(request())
    assert method == 'start' and isinstance(req, StartRequest)
    for value in ('fake-password', 'fake-psk', 'fake@hub', 'vpn.example', '10.23.45.2'):
        assert value not in repr(req)
    config = parse_l2tp_config(req.profile())
    assert (config.host, config.username, config.password, config.psk, config.routes) == (
        'vpn.example', 'fake@hub', 'fake-password', 'fake-psk', ('10.23.45.0/24',))


def test_only_fixed_methods_and_exact_fields():
    assert parse_request(b'{"version":1,"method":"status"}') == ('status', None)
    assert parse_request(b'{"version":1,"method":"stop"}') == ('stop', None)
    for raw in (b'', b'{}', b'null', b'\xff', b'x' * (MAX_MESSAGE + 1),
                b'{"version":true,"method":"status"}', b'{"version":1,"method":"status","extra":1}',
                b'{"version":1,"method":"status","method":"stop"}',
                b'{"version":1,"method":"remove"}', b'{"version":1,"method":"start"}'):
        with pytest.raises(ValueError): parse_request(raw)


@pytest.mark.parametrize('changes', [
    {'server': 'http://vpn.example'}, {'server': 'vpn.example:443'},
    {'username': 'evil\nPassword=injected'}, {'password': ' hidden'},
    {'password': 'foo\u0085#ignore'}, {'psk': '*' * 16}, {'psk': ''},
    {'network_cidr': '0.0.0.0/0'}, {'network_cidr': '10.23.45.1/24'},
    {'network_cidr': '8.8.8.0/24'}, {'network_cidr': '10.23.45.0/31'},
    {'vpn_ip': '10.23.45.0'}, {'vpn_ip': '10.23.46.1'}, {'vpn_ip': '::1'},
    {'method': 'anything'}, {'version': True}, {'other': 'private-secret'},
])
def test_invalid_values_are_rejected_without_echo(changes):
    with pytest.raises(ValueError) as exc:
        parse_request(request(**changes))
    assert 'private-secret' not in str(exc.value)
    assert 'fake-password' not in str(exc.value) and 'fake-psk' not in str(exc.value)


def test_utf16_limits_and_overlong_message_rejected():
    with pytest.raises(ValueError): parse_request(request(password='😀' * 129))
    with pytest.raises(ValueError): parse_request(b' ' * (MAX_MESSAGE + 1))
