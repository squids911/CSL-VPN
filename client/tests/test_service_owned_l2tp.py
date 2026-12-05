import threading
from types import SimpleNamespace

import pytest
from cslvpn_client.service_owned_l2tp import OwnedL2tpDriver
from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal
from cslvpn_client.service_tunnels import TemporaryTunnelError, TunnelCleanupRequired
from test_service_owned_wireguard import Backend


class Session:
    def __init__(self, owner): self.owner = owner
    def wait_connected(self, cancel):
        if cancel.is_set() or self.owner.fail_dial: raise TemporaryTunnelError('dial failed')
    def alive(self): return True


class Platform:
    def __init__(self): self.entries = set(); self.calls = set(); self.fail_stop = False; self.fail_dial = False
    def available(self, name): return name not in self.entries and name not in self.calls
    def create(self, name, config):
        assert config.psk == 'psk-secret'
        self.entries.add(name)
    def new_session(self): return Session(self)
    def start(self, session, name, config): self.calls.add(name)
    def stop(self, name, session):
        if self.fail_stop: raise OSError('uncertain call')
        self.calls.discard(name)
    def remove(self, name): self.entries.discard(name)


def profile(protocol='l2tp-ipsec'):
    conf = '[L2TP]\nServer=vpn.example\nUsername=user@hub\nPassword=pass\nPreSharedKey=psk-secret\n'
    return SimpleNamespace(enrolled=True, protocol=protocol, office_mode=False,
          configs={protocol: {'config': conf}}, vpn_ip='10.93.0.4',
          network_cidr='10.93.0.0/24', extra_routes='10.1.0.0/16')


def setup():
    backend, platform = Backend(), Platform()
    journal = TunnelOwnershipJournal(backend)
    return backend, platform, journal, OwnedL2tpDriver(journal, platform, lambda _: profile())


def test_recovery_precedes_release_and_does_not_touch_foreign():
    backend, platform, journal, driver = setup()
    handle = driver.connect('office', threading.Event())
    assert driver.alive('office', handle)
    platform.entries.add('foreign'); platform.calls.add('foreign')
    recovered = TunnelOwnershipJournal(backend)
    OwnedL2tpDriver(recovered, platform, lambda _: profile()).recover()
    assert platform.entries == {'foreign'} and platform.calls == {'foreign'}
    assert recovered.entries() == {}


def test_failed_dial_preserves_intent_and_session_until_cleanup_succeeds():
    _, platform, journal, driver = setup()
    platform.fail_dial = platform.fail_stop = True
    with pytest.raises(TunnelCleanupRequired) as exc: driver.connect('office', threading.Event())
    handle = exc.value.handle
    assert handle.session and exc.value.retry and journal.entries() and platform.entries
    platform.fail_stop = False
    driver.disconnect('office', handle)
    assert not journal.entries() and not platform.entries and not platform.calls


def test_cancel_after_profile_creation_cleans_profile_without_dial():
    _, platform, journal, driver = setup()
    cancel = threading.Event()
    original = platform.create
    def create(name, config): original(name, config); cancel.set()
    platform.create = create
    with pytest.raises(TemporaryTunnelError): driver.connect('office', cancel)
    assert not journal.entries() and not platform.entries and not platform.calls


def test_softether_l2tp_uses_same_validation_and_driver():
    _, platform, journal, driver = setup()
    driver._profile = lambda _: profile('softether-l2tp')
    h = driver.connect('office', threading.Event())
    driver.disconnect('office', h)
    assert journal.entries() == {}


def test_account_rejection_is_not_converted_to_a_retry():
    from cslvpn_client.service_tunnels import AuthorizationRejected
    _, platform, journal, driver = setup()
    def new_session():
        session = Session(platform)
        def reject(_cancel): raise AuthorizationRejected('rejected')
        session.wait_connected = reject
        return session
    platform.new_session = new_session
    with pytest.raises(AuthorizationRejected): driver.connect('office', threading.Event())
    assert not journal.entries() and not platform.entries and not platform.calls
