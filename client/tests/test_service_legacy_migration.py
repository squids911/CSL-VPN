"""Inactive parser primitive: no filesystem, registry, or Setup integration."""
import json
from dataclasses import asdict

import pytest

from cslvpn_client.service_app import MAX_STATE_BYTES
from cslvpn_client.service_legacy_migration import prepare_legacy_candidate
from cslvpn_client.settings import ClientState, NetworkProfile


def snapshot():
    state = ClientState(server='https://example.test', master_password='temporary-secret')
    state.networks['office'] = NetworkProfile(
        slug='office', member_id=2, agent_token='private-agent-token',
        configs={'wireguard': {'config': 'PrivateKey = private-test-key'}})
    return json.dumps(asdict(state)).encode()


def test_snapshot_parsed_without_reopening_and_candidate_redacted(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('candidate parsing must not access filesystem')
    monkeypatch.setattr('builtins.open', forbidden)
    raw = snapshot()
    candidate = prepare_legacy_candidate(raw)
    assert 'private' not in repr(candidate) and 'temporary' not in repr(candidate)
    first = candidate.copy_state()
    assert first.networks['office'].agent_token == 'private-agent-token'
    assert first.master_password == ''
    first.networks['office'].agent_token = 'modified'
    assert candidate.copy_state().networks['office'].agent_token == 'private-agent-token'


@pytest.mark.parametrize('raw', [
    b'', b'\xff', b'{"server":"secret",',
    b'{"server":"a","server":"b"}',
    b'{"unknown":"value"}',
    b'{"networks":{"x":{"slug":"y"}}}',
    b'{"network_slug":"only-slug"}',
    b'{"auto_connect":"yes"}',
    b'{"networks":{"x":{"slug":"x","auto_connect":1}}}',
    b'{"networks":NaN}',
    b'x' * (MAX_STATE_BYTES + 1),
])
def test_invalid_snapshots_fail_without_contents_in_error(raw):
    with pytest.raises(ValueError) as error:
        prepare_legacy_candidate(raw)
    assert 'secret' not in str(error.value)


def test_non_bytes_snapshot_rejected():
    for value in (None, 'x', bytearray(b'{}')):
        with pytest.raises(ValueError):
            prepare_legacy_candidate(value)


def test_parseable_candidate_is_not_a_security_approval():
    value = json.loads(snapshot())
    # Valid JSON and service-store field types do not authenticate this server
    # or prove that the contents can safely be used by an elevated service.
    value['server'] = 'https://attacker.example.test'
    value['networks']['office']['configs']['wireguard']['config'] += '\nPostUp = arbitrary-command'
    candidate = prepare_legacy_candidate(json.dumps(value).encode())
    assert candidate.copy_state().server == 'https://attacker.example.test'
    from cslvpn_client.service_wireguard import safe_wireguard_config
    with pytest.raises(ValueError):
        safe_wireguard_config(candidate.copy_state().networks['office'].configs['wireguard']['config'],
                              vpn_ip='10.93.0.3', network_cidr='10.93.0.0/24')
