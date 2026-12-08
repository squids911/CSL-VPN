"""Pure fake-platform tests; no actual OpenVPN or Windows integration."""
import threading
import pytest
from cslvpn_client.service_owned_openvpn import OwnedOpenVpnDriver, OwnedOpenVpn
from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal
from cslvpn_client.service_tunnels import AuthorizationRejected, PermanentTunnelError, TemporaryTunnelError, TunnelCleanupRequired
from test_service_openvpn_config import profile


class Memory:
    def __init__(self): self.raw = None
    def read(self): return self.raw
    def write_durable(self, value): self.raw = value


class Session:
    def __init__(self, name): self.name = name; self.is_connected = False
    def wait_connected(self, cancel):
        if cancel.is_set(): raise TemporaryTunnelError('cancelled')
        self.is_connected = True
    def connected(self): return self.is_connected


class Platform:
    def __init__(self): self.events = []; self.cleanup_ok = True; self.fail = None
    def available(self, name): return True
    def new(self, name): return Session(name)
    def prepare(self, session, text):
        assert 'ci-user' not in text and 'fake-password' not in text
        self.events.append('prepare')
        if self.fail == 'prepare': raise RuntimeError('secret should not leak')
    def start(self, session, login, password):
        assert login == 'ci-user@HUB' and password == 'fake-password'
        self.events.append('start')
        if self.fail == 'auth': raise AuthorizationRejected('fake-password')
        if self.fail == 'temporary': raise TemporaryTunnelError('fake-password')
    def cleanup(self, session): self.events.append('cleanup'); session.is_connected = False; return self.cleanup_ok


def setup():
    journal = TunnelOwnershipJournal(Memory()); platform = Platform()
    driver = OwnedOpenVpnDriver(journal, platform, lambda _: profile())
    return driver, journal, platform


def test_owned_lifecycle_hides_credentials_and_requires_cleanup():
    driver, journal, platform = setup()
    driver.recover()
    handle = driver.connect('test', threading.Event())
    assert driver.alive('test', handle)
    assert 'fake-password' not in repr(handle)
    assert platform.events == ['prepare', 'start'] and journal.entries()['test'] == handle.name
    driver.disconnect('test', handle)
    assert journal.entries() == {} and platform.events[-1] == 'cleanup'


def test_crash_journal_never_automatically_removes_unknown_processes():
    driver, journal, platform = setup()
    name = journal.reserve('test', available=platform.available)
    with pytest.raises(RuntimeError): driver.recover()
    assert journal.entries() == {'test': name} and platform.events == []


@pytest.mark.parametrize('failure,error', [('prepare', PermanentTunnelError), ('auth', AuthorizationRejected),
                                            ('temporary', TemporaryTunnelError)])
def test_error_cleanup_and_redaction(failure, error):
    driver, journal, platform = setup(); platform.fail = failure
    with pytest.raises(error) as exc: driver.connect('test', threading.Event())
    assert 'fake-password' not in str(exc.value) and 'secret should not leak' not in str(exc.value)
    assert journal.entries() == {} and platform.events[-1] == 'cleanup'


def test_uncertain_cleanup_returns_opaque_handle_and_retains_journal():
    driver, journal, platform = setup(); platform.fail = 'temporary'; platform.cleanup_ok = False
    with pytest.raises(TunnelCleanupRequired) as exc: driver.connect('test', threading.Event())
    handle = exc.value.handle
    assert exc.value.retry and journal.entries()['test'] == handle.name
    assert 'fake-password' not in repr(handle)
    with pytest.raises(RuntimeError): driver.disconnect('test', handle)
    platform.cleanup_ok = True
    driver.disconnect('test', handle)
    assert journal.entries() == {}


def test_cancel_before_reservation_or_forged_handle():
    driver, journal, platform = setup(); cancel = threading.Event(); cancel.set()
    with pytest.raises(TemporaryTunnelError): driver.connect('test', cancel)
    assert journal.entries() == {} and platform.events == []
    with pytest.raises(RuntimeError): driver.disconnect('test', OwnedOpenVpn('fake', Session('fake')))


def test_heartbeat_only_when_management_reports_connected():
    driver, journal, platform = setup(); calls = []
    driver._heartbeat = calls.append
    handle = driver.connect('test', threading.Event())
    handle.session.is_connected = False
    assert not driver.alive('test', handle) and not calls
    handle.session.is_connected = True
    assert driver.alive('test', handle) and calls == ['test']
    handle.session.is_connected = 1
    with pytest.raises(RuntimeError): driver.alive('test', handle)
    driver.disconnect('test', handle)
