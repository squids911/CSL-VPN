import threading
from types import SimpleNamespace

import pytest
from cslvpn_client.service_owned_l2tp import OwnedL2tpDriver
from cslvpn_client.service_ras_journal import RasOwnershipJournal
from cslvpn_client.service_tunnels import AuthorizationRejected, TemporaryTunnelError, TunnelCleanupRequired
from test_service_ras_journal import Backend, GUID, OTHER


class Session:
    def __init__(self, owner): self.owner = owner; self.is_closed = False
    def wait_connected(self, cancel):
        if self.owner.reject: raise AuthorizationRejected('rejected')
        if cancel.is_set() or self.owner.fail_dial: raise TemporaryTunnelError('dial failed')
    def alive(self): return True
    def closed(self): return self.is_closed


class Platform:
    def __init__(self):
        self.entries = {}; self.calls = set(); self.fail_stop = False; self.fail_dial = False
        self.reject = False; self.fail_create = False
    def available(self, name): return name not in self.entries and name not in self.calls
    def create(self, name, config):
        assert config.psk == 'psk-secret'
        self.entries[name] = GUID
        if self.fail_create: raise TemporaryTunnelError('creation outcome unknown')
    def identity(self, name): return self.entries.get(name)
    def new_session(self): return Session(self)
    def start(self, session, name, config): self.calls.add(name)
    def stop(self, name, session):
        if self.fail_stop: raise OSError('uncertain call')
        self.calls.discard(name); session.is_closed = True
    def remove_owned(self, name, guid):
        if self.entries.get(name) != guid: raise PermissionError('identity changed')
        del self.entries[name]


def profile(protocol='l2tp-ipsec'):
    conf = '[L2TP]\nServer=vpn.example\nUsername=user@hub\nPassword=pass\nPreSharedKey=psk-secret\n'
    return SimpleNamespace(enrolled=True, protocol=protocol, office_mode=False,
          configs={protocol: {'config': conf}}, vpn_ip='10.93.0.4',
          network_cidr='10.93.0.0/24', extra_routes='10.1.0.0/16')


def setup():
    backend, platform = Backend(), Platform()
    journal = RasOwnershipJournal(backend)
    return backend, platform, journal, OwnedL2tpDriver(journal, platform, lambda _: profile())


def test_normal_lifecycle_never_touches_foreign_profile():
    _, platform, journal, driver = setup()
    handle = driver.connect('office', threading.Event())
    assert driver.alive('office', handle)
    platform.entries['foreign'] = OTHER; platform.calls.add('foreign')
    driver.disconnect('office', handle)
    assert platform.entries == {'foreign': OTHER} and platform.calls == {'foreign'}
    assert journal.entries() == {}


def test_recovery_of_inflight_dial_is_blocked_even_if_no_connection_is_enumerated():
    backend, platform, journal, driver = setup()
    handle = driver.connect('office', threading.Event())
    platform.calls.clear()  # absence from RAS enumeration proves nothing
    recovered = RasOwnershipJournal(backend)
    with pytest.raises(RuntimeError): OwnedL2tpDriver(recovered, platform, lambda _: profile()).recover()
    assert recovered.entries()['office']['phase'] == 'dialing'
    assert handle.name in platform.entries
    driver.disconnect('office', handle)


def test_failed_dial_preserves_intent_and_session_until_cleanup_succeeds():
    _, platform, journal, driver = setup()
    platform.fail_dial = platform.fail_stop = True
    with pytest.raises(TunnelCleanupRequired) as exc: driver.connect('office', threading.Event())
    handle = exc.value.handle
    assert handle.session and exc.value.retry and journal.entries() and platform.entries
    platform.fail_stop = False
    driver.disconnect('office', handle)
    assert not journal.entries() and not platform.entries and not platform.calls


def test_ambiguous_create_is_never_deleted_even_with_matching_name():
    _, platform, journal, driver = setup()
    platform.fail_create = True
    with pytest.raises(TunnelCleanupRequired) as exc: driver.connect('office', threading.Event())
    assert journal.entries()['office']['phase'] == 'creating'
    with pytest.raises(RuntimeError): driver.disconnect('office', exc.value.handle)
    assert platform.entries


def test_cancel_after_confirmed_profile_cleans_up_without_dial():
    _, platform, journal, driver = setup()
    cancel = threading.Event()
    original = platform.create
    def create(name, config): original(name, config); cancel.set()
    platform.create = create
    with pytest.raises(TemporaryTunnelError): driver.connect('office', cancel)
    assert not journal.entries() and not platform.entries and not platform.calls


def test_recovery_checks_guid_and_refuses_replacement():
    backend, platform, journal, driver = setup()
    name = journal.reserve('office', available=platform.available)
    journal.begin_create('office', name); platform.entries[name] = GUID
    journal.created('office', name, GUID)
    platform.entries[name] = OTHER
    with pytest.raises(RuntimeError): driver.recover()
    assert platform.entries[name] == OTHER and journal.entries()
    platform.entries[name] = GUID
    driver.recover()
    assert not platform.entries and not journal.entries()


def test_softether_l2tp_uses_same_validation_and_driver():
    _, platform, journal, driver = setup()
    driver._profile = lambda _: profile('softether-l2tp')
    h = driver.connect('office', threading.Event())
    driver.disconnect('office', h)
    assert journal.entries() == {}


def test_account_rejection_is_not_converted_to_a_retry():
    _, platform, journal, driver = setup()
    platform.reject = True
    with pytest.raises(AuthorizationRejected): driver.connect('office', threading.Event())
    assert not journal.entries() and not platform.entries and not platform.calls


def test_sstp_uses_shared_journal_and_never_exposes_credentials():
    from cslvpn_client.service_sstp_config import parse_sstp_config
    from test_service_sstp_config import profile as sstp_profile
    class SstpPlatform(Platform):
        def create(self, name, config):
            assert config.server == 'v.csl.by:4443' and config.username == 'ci-user@CSL_TEST'
            self.entries[name] = GUID
    backend, platform = Backend(), SstpPlatform()
    journal = RasOwnershipJournal(backend)
    driver = OwnedL2tpDriver(journal, platform, lambda _: sstp_profile(), parser=parse_sstp_config)
    handle = driver.connect('office', threading.Event())
    assert journal.entries()['office']['phase'] == 'dialing'
    assert b'fake-password' not in backend.read()
    driver.disconnect('office', handle)
    assert journal.entries() == {} and not platform.entries


def test_ambiguous_create_timeout_blocks_even_if_profile_not_visible_yet():
    backend, platform, journal, driver = setup()
    def late_creation(name, config):
        raise TemporaryTunnelError('provider may still complete after timeout')
    platform.create = late_creation
    with pytest.raises(TunnelCleanupRequired) as exc:
        driver.connect('office', threading.Event())
    assert journal.entries()['office']['phase'] == 'creating'
    assert platform.identity(exc.value.handle.name) is None
    with pytest.raises(RuntimeError): driver.disconnect('office', exc.value.handle)
    with pytest.raises(RuntimeError):
        OwnedL2tpDriver(RasOwnershipJournal(backend), platform, lambda _: profile()).recover()
    # Model provider finishing late: ownership is still retained and the
    # unverified entry is never deleted based only on its name.
    platform.entries[exc.value.handle.name] = GUID
    with pytest.raises(RuntimeError): driver.disconnect('office', exc.value.handle)
    assert journal.entries() and platform.entries


@pytest.mark.parametrize('output_handle', [None, 123])
def test_native_dial_exception_cannot_release_journal_or_profile(output_handle):
    import ctypes as c
    from cslvpn_client import service_ras_dial as ras
    from test_service_ras_dial import FakeRas
    backend, platform, journal, driver = setup()
    api = FakeRas()
    def interrupted(_extension, _book, _ptr, _kind, _notifier, output):
        if output_handle is not None:
            c.cast(output, c.POINTER(ras.w.HANDLE)).contents.value = output_handle
        raise OSError('synthetic native interruption')
    api.RasDialW = interrupted
    platform.new_session = lambda: ras.RasDialSession(api)
    platform.start = lambda session, name, config: session.start('common.pbk', name, config.username, config.password)
    platform.stop = lambda name, session: session.close()
    with pytest.raises(TunnelCleanupRequired) as exc:
        driver.connect('office', threading.Event())
    handle = exc.value.handle
    assert journal.entries()['office']['phase'] == 'dialing'
    assert handle.name in platform.entries and not handle.session.closed()
    with pytest.raises(TemporaryTunnelError):
        driver.disconnect('office', handle)
    assert journal.entries()['office']['phase'] == 'dialing' and handle.name in platform.entries
