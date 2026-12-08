"""Experimental policy only: these tests never launch a real WireGuard tunnel."""
import math

import pytest

from cslvpn_client.service_wireguard import auto_wireguard_configs
from cslvpn_client.service_wireguard_auto import AutoEndpointPolicy
from test_service_wireguard import CONFIG, PRIVATE, PUBLIC


def test_two_candidates_keep_server_identity_and_route_office_outside_vpn():
    public, office = auto_wireguard_configs(CONFIG, vpn_ip='10.93.0.4',
        network_cidr='10.93.0.0/24', office_host='10.254.100.252')
    for text in (public, office):
        assert f'PrivateKey = {PRIVATE}\n' in text
        assert f'PublicKey = {PUBLIC}\n' in text
        assert 'Address = 10.93.0.4/32\n' in text
    assert 'Endpoint = v.csl.by:51821\n' in public
    assert '10.254.100.0/24' in public
    assert 'Endpoint = 10.254.100.252:51821\n' in office
    assert 'AllowedIPs = 10.93.0.0/24\n' in office
    assert '10.254.100.0/24' not in office
    assert 'Endpoint = v.csl.by:51821' in CONFIG  # original not modified


@pytest.mark.parametrize('host', ['8.8.8.8', '10.93.0.1', None, '10.254.100.252;cmd'])
def test_unsafe_candidate_fails_before_use(host):
    with pytest.raises(ValueError) as exc:
        auto_wireguard_configs(CONFIG, vpn_ip='10.93.0.4',
            network_cidr='10.93.0.0/24', office_host=host)
    assert PRIVATE not in str(exc.value) and PUBLIC not in str(exc.value)


def test_public_then_office_only_after_probe_and_reliable_negative():
    p = AutoEndpointPolicy(trial_seconds=20, retry_seconds=30)
    public = p.start(0)
    assert public.endpoint == 'public'
    assert p.observe(public, 100, 'no_handshake') is None  # no probe
    assert p.observe(public, 101, 'sent') is None
    assert p.observe(public, 120, 'no_handshake') is None
    assert p.observe(public, 121, 'unknown') is None  # reader failed, not a negative
    office = p.observe(public, 122, 'no_handshake')
    assert office.endpoint == 'office' and office.generation != public.generation
    assert p.observe(public, 123, 'verified') is None  # old trial cannot win
    assert p.phase == 'probing'
    p.observe(office, 124, 'verified')
    assert p.phase == 'connected'
    assert p.observe(office, 1000, 'no_handshake') is None  # idle isn't failure
    assert p.phase == 'connected'


def test_failed_candidates_back_off_and_network_change_invalidates_results():
    p = AutoEndpointPolicy(trial_seconds=2, retry_seconds=10)
    a = p.start(0)
    p.observe(a, 0, 'sent')
    b = p.observe(a, 2, 'no_handshake')
    p.observe(b, 3, 'sent')
    assert p.observe(b, 5, 'no_handshake') is None
    assert p.phase == 'waiting'
    assert p.retry(14.99) is None
    c = p.retry(15)
    assert c.endpoint == 'public'
    d = p.network_changed(16)
    assert d.endpoint == 'public' and d.generation != c.generation
    assert p.observe(c, 17, 'verified') is None
    p.stop(18)
    assert p.observe(d, 19, 'verified') is None
    assert p.phase == 'stopped'


def test_bad_time_and_transition_inputs_are_rejected():
    for value in (0, -1, math.nan, math.inf, True, '5'):
        with pytest.raises(ValueError): AutoEndpointPolicy(trial_seconds=value)
    p = AutoEndpointPolicy()
    with pytest.raises(RuntimeError): p.network_changed(0)
    a = p.start(10)
    with pytest.raises(RuntimeError): p.start(10)
    with pytest.raises(ValueError): p.observe(a, 9, 'sent')
    with pytest.raises(ValueError): p.observe(a, 11, 'invented')
