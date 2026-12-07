import threading
import time
from types import SimpleNamespace

import pytest
from cslvpn_client.service_owned_wireguard import OwnedWireGuardDriver
from cslvpn_client.service_tunnel_journal import TunnelOwnershipJournal
from cslvpn_client.service_tunnels import TunnelController, TemporaryTunnelError
from test_service_wireguard import CONFIG


class Backend:
    def __init__(self): self.value = None
    def read(self): return self.value
    def write_durable(self, raw): self.value = raw


class Platform:
    def __init__(self):
        self.services = set()
        self.configs = set()
        self.fail_install = False
        self.fail_cleanup = False
        self.events = []
    def available(self, name): return name not in self.services and name not in self.configs
    def install(self, name, config):
        self.events.append('install')
        assert 'PrivateKey' in config
        self.configs.add(name)
        self.services.add(name)
        if self.fail_install: raise TemporaryTunnelError('install outcome unknown')
    def uninstall(self, name):
        self.events.append('uninstall')
        if self.fail_cleanup: raise OSError('cleanup failed')
        self.services.discard(name)
    def remove_config(self, name):
        self.events.append('remove_config')
        self.configs.discard(name)
    def alive(self, name): return name in self.services


def profile():
    return SimpleNamespace(enrolled=True, protocol='wireguard', configs={'wireguard': {'config': CONFIG}},
                           vpn_ip='10.93.0.4', network_cidr='10.93.0.0/24',
                           office_mode=False, office_host='10.254.100.252')


def setup():
    backend, platform = Backend(), Platform()
    journal = TunnelOwnershipJournal(backend)
    return backend, platform, journal, OwnedWireGuardDriver(journal, platform, lambda _: profile())


def test_ownership_precedes_install_and_recovery_is_idempotent():
    backend, platform, journal, driver = setup()
    original = platform.install
    def install(name, config):
        assert journal.entries() == {'office': name}
        original(name, config)
    platform.install = install
    handle = driver.connect('office', threading.Event())
    assert driver.alive('office', handle)
    reopened = TunnelOwnershipJournal(backend)
    OwnedWireGuardDriver(reopened, platform, lambda _: profile()).recover()
    assert not platform.services and not platform.configs and reopened.entries() == {}
    assert platform.events[-2:] == ['uninstall', 'remove_config']


def test_recovery_failure_leaves_intent_and_never_removes_other_names():
    backend, platform, journal, driver = setup()
    driver.connect('office', threading.Event())
    platform.services.add('foreign')
    platform.fail_cleanup = True
    with pytest.raises(OSError): driver.recover()
    assert journal.entries() and 'foreign' in platform.services
    platform.fail_cleanup = False
    driver.recover()
    assert platform.services == {'foreign'} and journal.entries() == {}


def wait(predicate):
    end = time.monotonic() + 3
    while time.monotonic() < end:
        if predicate(): return
        time.sleep(.01)
    raise AssertionError('timeout')


def test_failed_install_keeps_handle_until_cleanup_actually_succeeds():
    backend, platform, journal, driver = setup()
    platform.fail_install = platform.fail_cleanup = True
    controller = TunnelController({'office': True}, driver, delays=(.05,), health_interval=.1)
    wait(lambda: controller.status('office')['state'] == 'cleanup')
    assert journal.entries() and platform.services
    assert not controller.inactive('office')
    platform.fail_install = platform.fail_cleanup = False
    wait(lambda: controller.status('office')['state'] == 'connected')
    assert controller.close(timeout=2)
    assert not journal.entries() and not platform.services and not platform.configs


def test_invalid_profile_never_allocates_or_installs():
    backend, platform, journal, driver = setup()
    p = profile()
    p.protocol = 'softether-sstp'
    driver._profile = lambda _: p
    with pytest.raises(Exception): driver.connect('office', threading.Event())
    assert journal.entries() == {} and platform.events == []


def test_cancelled_failed_install_keeps_handle_until_cleanup_before_stop():
    backend, platform, journal, driver = setup()
    entered, release = threading.Event(), threading.Event()
    def slow_install(name, config):
        platform.services.add(name)
        platform.configs.add(name)
        entered.set()
        release.wait(2)
        raise TemporaryTunnelError('uncertain install')
    platform.install = slow_install
    platform.fail_cleanup = True
    controller = TunnelController({'office': True}, driver, delays=(.03,))
    assert entered.wait(1)
    controller.set_desired('office', False)
    release.set()
    wait(lambda: controller.status('office')['state'] == 'cleanup')
    assert not controller.close(timeout=.1)
    assert journal.entries() and platform.services
    platform.fail_cleanup = False
    assert controller.close(timeout=2)
    assert journal.entries() == {} and not platform.services and not platform.configs


def test_application_recovers_before_autoconnect_and_copies_profile():
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.settings import ClientState, NetworkProfile
    class StoreBackend:
        def __init__(self): self.raw = None
        def read(self): return self.raw
        def write(self, raw): self.raw = raw
        def write_durable(self, raw): self.raw = raw
    state = ClientState(auto_connect=True)
    state.networks['office'] = NetworkProfile(slug='office', member_id=1, agent_token='token',
        vpn_ip='10.93.0.4', network_cidr='10.93.0.0/24', configs={'wireguard': {'config': CONFIG}})
    order = []
    class Driver:
        def recover(self): order.append('recover')
        def connect(self, slug, cancel):
            assert order == ['recover']
            server, copy = self.get_profile(slug)
            copy.agent_token = 'modified'
            order.append('connect')
            return 'handle'
        def disconnect(self, slug, handle): order.append('disconnect')
        def alive(self, slug, handle): return True
    driver = Driver()
    def factory(get_profile):
        driver.get_profile = get_profile
        return driver
    app = ServiceApplication(ServiceProfileStore(StoreBackend(), lambda: state), tunnel_driver_factory=factory)
    try:
        wait(lambda: app.snapshot()['networks'][0]['tunnel']['state'] == 'connected')
        assert driver.get_profile('office')[1].agent_token == 'token'
    finally:
        app.close()
    assert order == ['recover', 'connect', 'disconnect']


def test_recovery_failure_prevents_any_tunnel_worker_from_starting():
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.settings import ClientState, NetworkProfile
    class StoreBackend:
        def __init__(self): self.raw = None
        def read(self): return self.raw
        def write(self, raw): self.raw = raw
    class Broken:
        def recover(self): raise OSError('cleanup failed')
        def connect(self, *_): raise AssertionError('worker was started')
    state = ClientState(auto_connect=True)
    state.networks['office'] = NetworkProfile(slug='office', member_id=1, agent_token='token')
    with pytest.raises(OSError):
        ServiceApplication(ServiceProfileStore(StoreBackend(), lambda: state),
                           tunnel_driver_factory=lambda _: Broken())


def test_manual_office_mode_persists_and_selects_endpoint_without_mutating_profile():
    """Exercise app setting -> owned driver -> config, not a real VPN handshake."""
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.settings import ClientState, NetworkProfile

    class StoreBackend:
        def __init__(self): self.raw = None
        def read(self): return self.raw
        def write(self, raw): self.raw = raw
        def write_durable(self, raw): self.raw = raw

    class CapturingPlatform(Platform):
        def __init__(self):
            super().__init__()
            self.installed = []
        def install(self, name, config):
            self.installed.append(config)
            super().install(name, config)

    state = ClientState(auto_connect=False)
    state.networks['office'] = NetworkProfile(
        slug='office', member_id=1, agent_token='test-token', vpn_ip='10.93.0.4',
        network_cidr='10.93.0.0/24', configs={'wireguard': {'config': CONFIG}})
    store = ServiceProfileStore(StoreBackend(), lambda: state)
    platform = CapturingPlatform()
    journal = TunnelOwnershipJournal(Backend())
    app = ServiceApplication(store, tunnel_driver_factory=lambda get_profile:
        OwnedWireGuardDriver(journal, platform, lambda slug: get_profile(slug)[1]))
    try:
        app.update_network_office('office', {'office_mode': True, 'office_host': '10.254.100.252'})
        assert store.read().networks['office'].office_mode is True
        assert store.read().networks['office'].configs['wireguard']['config'] == CONFIG
        app.set_tunnel_desired('office', True)
        wait(lambda: app.snapshot()['networks'][0]['tunnel']['state'] == 'connected')
        assert 'Endpoint = 10.254.100.252:51821\n' in platform.installed[-1]
        assert 'AllowedIPs = 10.93.0.0/24\n' in platform.installed[-1]
        assert '10.254.100.0/24' not in platform.installed[-1]
        with pytest.raises(RuntimeError, match='active'):
            app.update_network_office('office', {'office_mode': False})
        app.set_tunnel_desired('office', False)
        wait(lambda: app.snapshot()['networks'][0]['tunnel']['state'] == 'idle')
        app.update_network_office('office', {'office_mode': False})
        app.set_tunnel_desired('office', True)
        wait(lambda: app.snapshot()['networks'][0]['tunnel']['state'] == 'connected')
        assert 'Endpoint = v.csl.by:51821\n' in platform.installed[-1]
        assert 'AllowedIPs = 10.93.0.0/24, 10.254.100.0/24\n' in platform.installed[-1]
        assert store.read().networks['office'].configs['wireguard']['config'] == CONFIG
    finally:
        app.close()
    assert not journal.entries() and not platform.services and not platform.configs
