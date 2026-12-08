"""Ownership and candidate selection with fake platform/probe; not a VPN test."""
import threading

import pytest

from cslvpn_client.service_owned_wireguard_auto import AutoOwnedWireGuardDriver
from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal
from cslvpn_client.service_tunnels import (AuthorizationRejected, PermanentTunnelError,
                                           TemporaryTunnelError, TunnelCleanupRequired)
from test_service_owned_wireguard import Backend, Platform, profile
from test_service_wireguard import CONFIG, PRIVATE, PUBLIC


class PlatformCapture(Platform):
    def __init__(self):
        super().__init__()
        self.attempts = []
    def install(self, name, config):
        assert not self.services and not self.configs  # at most one active owner
        self.attempts.append((name, config))
        super().install(name, config)


def setup(probe, access=None):
    backend, platform = Backend(), PlatformCapture()
    journal = TunnelOwnershipJournal(backend)
    p = profile()
    driver = AutoOwnedWireGuardDriver(journal, platform, lambda _: p,
                                      probe=probe, check_access=access)
    return p, platform, journal, driver


def test_public_success_keeps_one_journaled_tunnel_until_disconnect():
    p, platform, journal, driver = setup(lambda name, peer, cancel: 'verified')
    handle = driver.connect('office', threading.Event())
    assert len(platform.attempts) == 1
    assert 'Endpoint = v.csl.by:51821' in platform.attempts[0][1]
    assert journal.entries() == {'office': handle.name}
    assert p.configs['wireguard']['config'] == CONFIG
    assert driver.alive('office', handle)
    driver.disconnect('office', handle)
    assert not journal.entries() and not platform.services and not platform.configs


def test_fallback_waits_for_complete_cleanup_and_preserves_peer_identity():
    outcomes = iter(['timeout', 'verified'])
    p, platform, journal, driver = setup(lambda name, peer, cancel: next(outcomes))
    handle = driver.connect('office', threading.Event())
    assert len(platform.attempts) == 2
    first, second = platform.attempts
    assert first[0] != second[0] == handle.name
    assert platform.events == ['install', 'uninstall', 'remove_config', 'install']
    assert 'Endpoint = 10.254.100.252:51821' in second[1]
    assert 'AllowedIPs = 10.93.0.0/24\n' in second[1]
    assert '10.254.100.0/24' not in second[1]
    for _, text in platform.attempts:
        assert f'PrivateKey = {PRIVATE}\n' in text and f'PublicKey = {PUBLIC}\n' in text
    assert p.configs['wireguard']['config'] == CONFIG
    driver.disconnect('office', handle)
    assert not journal.entries()


def test_unknown_observation_does_not_fallback():
    _, platform, journal, driver = setup(lambda name, peer, cancel: 'unknown')
    with pytest.raises(TemporaryTunnelError):
        driver.connect('office', threading.Event())
    assert len(platform.attempts) == 1
    assert not journal.entries() and not platform.services and not platform.configs


def test_both_timeout_leave_no_resources():
    _, platform, journal, driver = setup(lambda name, peer, cancel: 'timeout')
    with pytest.raises(TemporaryTunnelError):
        driver.connect('office', threading.Event())
    assert len(platform.attempts) == 2
    assert not journal.entries() and not platform.services and not platform.configs


def test_uncertain_cleanup_holds_ownership_and_blocks_fallback():
    _, platform, journal, driver = setup(lambda name, peer, cancel: 'timeout')
    platform.fail_cleanup = True
    with pytest.raises(TunnelCleanupRequired) as exc:
        driver.connect('office', threading.Event())
    assert exc.value.retry is True
    assert len(platform.attempts) == 1
    assert journal.entries() == {'office': exc.value.handle.name}
    assert platform.services
    platform.fail_cleanup = False
    driver.disconnect('office', exc.value.handle)
    assert not journal.entries() and not platform.services and not platform.configs


def test_cancel_during_probe_never_starts_office():
    entered, release, cancel = threading.Event(), threading.Event(), threading.Event()
    def probe(name, peer, event):
        entered.set()
        release.wait(2)
        return 'timeout'
    _, platform, journal, driver = setup(probe)
    errors = []
    def run():
        try: driver.connect('office', cancel)
        except Exception as exc: errors.append(exc)
    thread = threading.Thread(target=run)
    thread.start()
    assert entered.wait(1)
    cancel.set()
    release.set()
    thread.join(2)
    assert not thread.is_alive() and len(errors) == 1
    assert isinstance(errors[0], TemporaryTunnelError)
    assert len(platform.attempts) == 1
    assert not journal.entries() and not platform.services and not platform.configs


def test_denied_access_and_invalid_config_have_no_side_effects():
    def deny(slug): raise AuthorizationRejected('do not leak')
    p, platform, journal, driver = setup(lambda name, peer, cancel: 'verified', access=deny)
    with pytest.raises(AuthorizationRejected):
        driver.connect('office', threading.Event())
    assert not platform.attempts and not journal.entries()
    p.office_host = '8.8.8.8'
    with pytest.raises(PermanentTunnelError) as exc:
        driver.connect('office', threading.Event())
    assert PRIVATE not in str(exc.value) and PUBLIC not in str(exc.value)
    assert not platform.attempts and not journal.entries()


def test_uncertain_install_and_probe_errors_never_leak_secrets():
    def bad(name, peer, cancel): raise RuntimeError('test-secret-value')
    _, platform, journal, driver = setup(bad)
    with pytest.raises(PermanentTunnelError) as exc:
        driver.connect('office', threading.Event())
    assert 'test-secret-value' not in str(exc.value)
    assert len(platform.attempts) == 1 and not journal.entries()
    platform.fail_install = True
    platform.fail_cleanup = True
    with pytest.raises(TunnelCleanupRequired) as held:
        driver.connect('office', threading.Event())
    assert held.value.retry is True and len(platform.attempts) == 2
    assert journal.entries() == {'office': held.value.handle.name}


def test_service_reports_connecting_until_office_handshake_is_verified():
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.settings import ClientState, NetworkProfile
    from test_service_owned_wireguard import wait

    class StoreBackend:
        def __init__(self): self.raw = None
        def read(self): return self.raw
        def write(self, raw): self.raw = raw
        def write_durable(self, raw): self.raw = raw

    state = ClientState(auto_connect=False)
    state.networks['office'] = NetworkProfile(slug='office', member_id=1,
        agent_token='test-token', vpn_ip='10.93.0.4', network_cidr='10.93.0.0/24',
        office_host='10.254.100.252', configs={'wireguard': {'config': CONFIG}})
    store = ServiceProfileStore(StoreBackend(), lambda: state)
    platform, journal = PlatformCapture(), TunnelOwnershipJournal(Backend())
    entered, release = threading.Event(), threading.Event()
    calls = []
    def probe(name, peer, cancel):
        assert peer == PUBLIC
        calls.append(name)
        if len(calls) == 1: return 'timeout'
        entered.set()
        release.wait(2)
        return 'verified'
    app = ServiceApplication(store, tunnel_driver_factory=lambda get_profile:
        AutoOwnedWireGuardDriver(journal, platform, lambda slug: get_profile(slug)[1], probe=probe))
    try:
        app.set_tunnel_desired('office', True)
        assert entered.wait(1)
        assert app.snapshot()['networks'][0]['tunnel']['state'] == 'connecting'
        assert len(platform.attempts) == 2
        assert 'Endpoint = 10.254.100.252:51821' in platform.attempts[-1][1]
        release.set()
        wait(lambda: app.snapshot()['networks'][0]['tunnel']['state'] == 'connected')
        assert store.read().networks['office'].configs['wireguard']['config'] == CONFIG
    finally:
        release.set()
        app.close()
    assert not journal.entries() and not platform.services and not platform.configs
