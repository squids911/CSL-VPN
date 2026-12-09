"""Tests for the inactive service-owned state storage building block."""
import json

import pytest

from cslvpn_client.core import ClientCore
from cslvpn_client.service_app import load_client_state
from cslvpn_client.service_profile import MAX_PROFILE_BYTES, ServiceProfileStore, _decode, _encode
from cslvpn_client.settings import ClientState, NetworkProfile


class Backend:
    def __init__(self, value=None):
        self.value = value
        self.fail_write = False
        self.writes = 0

    def read(self):
        return self.value

    def write(self, value):
        if self.fail_write:
            raise OSError('write failed')
        self.value = value
        self.writes += 1


def fixture():
    state = ClientState(server='https://example.test', master_password='temporary-password')
    state.networks['office'] = NetworkProfile(
        slug='office', member_id=7, agent_token='fake-token',
        configs={'wireguard': {'config': 'PrivateKey = fake-key'}})
    return state


def test_one_time_migration_preserves_old_file_and_profile(tmp_path):
    source = tmp_path / 'client.json'
    original = fixture()
    original.save(source)
    before = source.read_bytes()
    backend = Backend()
    store = ServiceProfileStore(backend, lambda: load_client_state(source))
    assert source.read_bytes() == before
    assert store.read().networks['office'].agent_token == 'fake-token'
    assert store.read().master_password == ''
    assert b'temporary-password' not in backend.value
    assert backend.writes == 1
    def unexpected():
        raise AssertionError('legacy source read twice')
    reopened = ServiceProfileStore(backend, unexpected)
    assert reopened.read().networks['office'].configs == original.networks['office'].configs
    assert backend.writes == 1


def test_failed_write_is_not_published_and_read_returns_copy():
    backend = Backend()
    store = ServiceProfileStore(backend, fixture)
    old_bytes = backend.value
    state = store.read()
    state.server = 'https://new.example.test'
    assert store.read().server == 'https://example.test'
    backend.fail_write = True
    with pytest.raises(OSError):
        store.replace(state)
    assert backend.value == old_bytes
    assert store.read().server == 'https://example.test'
    backend.fail_write = False
    store.replace(state)
    assert store.read().server == 'https://new.example.test'


def test_invalid_or_corrupt_data_never_overwrites_existing_profile():
    broken = Backend(b'{"version":1,"state":')
    with pytest.raises(ValueError):
        ServiceProfileStore(broken, fixture)
    assert broken.writes == 0
    for raw in (b'', b'\xff', b'{}', b'{"version":true,"state":{}}',
                b'{"version":1,"version":1,"state":{}}', b'x' * (MAX_PROFILE_BYTES + 1)):
        with pytest.raises(ValueError):
            _decode(raw)
    backend = Backend()
    store = ServiceProfileStore(backend, fixture)
    old_bytes = backend.value
    invalid = store.read()
    invalid.networks['office'].auto_connect = 'yes'
    with pytest.raises(ValueError):
        store.replace(invalid)
    assert backend.value == old_bytes
    invalid = store.read()
    invalid.networks['office'].slug = 'different'
    with pytest.raises(ValueError):
        store.replace(invalid)
    assert backend.value == old_bytes
    # A future format must never be downgraded or silently overwritten.
    payload = json.loads(old_bytes)
    payload['version'] = 2
    backend.value = json.dumps(payload).encode()
    with pytest.raises(ValueError):
        ServiceProfileStore(backend, fixture)
    assert json.loads(backend.value)['version'] == 2


def test_migration_failure_never_commits():
    backend = Backend()
    def broken():
        raise OSError('legacy profile unavailable')
    with pytest.raises(OSError):
        ServiceProfileStore(backend, broken)
    assert backend.value is None and backend.writes == 0
    with pytest.raises(ValueError):
        _encode(ClientState(networks={'bad': {'slug': 'bad'}}))


def test_core_can_use_single_owner_store_without_writing_legacy_file(monkeypatch):
    backend = Backend()
    store = ServiceProfileStore(backend, fixture)
    def forbidden(*_args, **_kwargs):
        raise AssertionError('legacy file must not be written')
    monkeypatch.setattr(ClientState, 'save', forbidden)
    core = ClientCore(state_store=store)
    core.set_server('https://changed.example.test/')
    assert store.read().server == 'https://changed.example.test'
    assert store.read().networks['office'].agent_token == 'fake-token'
    with pytest.raises(ValueError):
        ClientCore(state=fixture(), state_store=store)


def test_corrupt_legacy_file_is_not_replaced_by_empty_profile(tmp_path):
    path = tmp_path / 'client.json'
    path.write_text('{"broken":', encoding='utf-8')
    old = path.read_bytes()
    backend = Backend()
    with pytest.raises(ValueError):
        ServiceProfileStore(backend, lambda: load_client_state(path))
    assert backend.value is None and backend.writes == 0
    assert path.read_bytes() == old


def test_service_runtime_settings_are_strict_private_and_roll_back():
    from cslvpn_client.service_protocol import response_for
    from cslvpn_client.service_runtime import ServiceApplication

    backend = Backend()
    store = ServiceProfileStore(backend, fixture)
    app = ServiceApplication(store)
    def request(method, **fields):
        payload = json.dumps({'version': 1, 'method': method, **fields}).encode()
        return json.loads(response_for(payload, app.snapshot, application=app))
    snapshot = request('app_snapshot')['app']
    assert snapshot['networks'][0]['slug'] == 'office'
    assert 'fake-token' not in str(snapshot) and 'fake-key' not in str(snapshot)
    assert request('get_app_settings')['settings'] == {'auto_connect': True, 'auto_reconnect': True}
    assert request('set_app_settings', changes={'auto_connect': False})['settings'] == {
        'auto_connect': False, 'auto_reconnect': True}
    assert store.read().auto_connect is False
    for bad in ({}, {'auto_connect': 1}, {'auto_connect': 'true'},
                {'server': 'https://evil.test'}, {'agent_token': 'secret'}, []):
        assert request('set_app_settings', changes=bad) == {'ok': False, 'error': 'invalid request'}
    assert request('set_app_settings', changes={'auto_reconnect': False}, path='x')['ok'] is False
    backend.fail_write = True
    assert request('set_app_settings', changes={'auto_connect': True}) == {
        'ok': False, 'error': 'application settings unavailable'}
    assert app.get_settings()['auto_connect'] is False
    assert app.snapshot()['auto_connect'] is False
    assert store.read().auto_connect is False
    backend.fail_write = False
    assert request('set_app_settings', changes={'auto_reconnect': False})['settings']['auto_reconnect'] is False
    assert store.read().auto_reconnect is False


def test_service_runtime_serializes_independent_setting_updates():
    import threading
    from cslvpn_client.service_runtime import ServiceApplication
    backend = Backend()
    store = ServiceProfileStore(backend, fixture)
    app = ServiceApplication(store)
    first = threading.Thread(target=app.update_settings, args=({'auto_connect': False},))
    second = threading.Thread(target=app.update_settings, args=({'auto_reconnect': False},))
    first.start()
    second.start()
    first.join(timeout=2)
    second.join(timeout=2)
    assert not first.is_alive() and not second.is_alive()
    assert app.get_settings() == {'auto_connect': False, 'auto_reconnect': False}
    assert store.read().auto_connect is False and store.read().auto_reconnect is False


def test_service_network_autoconnect_is_exact_restricted_and_rollback_safe():
    from cslvpn_client.service_protocol import response_for
    from cslvpn_client.service_runtime import ServiceApplication
    state = fixture()
    state.networks['a' * 33] = NetworkProfile(slug='a' * 33)
    backend = Backend()
    store = ServiceProfileStore(backend, lambda: state)
    app = ServiceApplication(store)
    def request(slug, enabled, **extra):
        payload = json.dumps({'version': 1, 'method': 'set_network_auto_connect',
                              'slug': slug, 'enabled': enabled, **extra}).encode()
        return json.loads(response_for(payload, app.snapshot, application=app))
    snapshot = app.snapshot()['networks']
    assert snapshot[0]['auto_connect_editable'] is True
    assert snapshot[1]['auto_connect_editable'] is False
    assert request('office', False)['network'] == {'auto_connect': False}
    assert store.read().networks['office'].auto_connect is False
    for slug, enabled in (('', True), ('../office', True), ('a' * 33, True),
                          ('office', 1), ('office', 'false'), ('office', None)):
        assert request(slug, enabled) == {'ok': False, 'error': 'invalid request'}
    assert request('missing', False) == {'ok': False, 'error': 'network setting unavailable'}
    assert request('office', True, path='ignored')['ok'] is False
    backend.fail_write = True
    assert request('office', True) == {'ok': False, 'error': 'network setting unavailable'}
    assert app.snapshot()['networks'][0]['auto_connect'] is False
    assert store.read().networks['office'].auto_connect is False


def test_office_settings_validate_partial_update_and_rollback():
    from cslvpn_client.service_protocol import response_for
    from cslvpn_client.service_runtime import ServiceApplication
    backend = Backend()
    store = ServiceProfileStore(backend, fixture)
    app = ServiceApplication(store)
    def request(slug, changes, **extra):
        payload = json.dumps({'version': 1, 'method': 'set_network_office',
                              'slug': slug, 'changes': changes, **extra}).encode()
        return json.loads(response_for(payload, app.snapshot, application=app))
    assert request('office', {'office_mode': True, 'office_host': '10.254.100.252'})['office'] == {
        'office_mode': True, 'office_host': '10.254.100.252'}
    # One independent change must not reset a concurrent update of the other field.
    assert request('office', {'office_host': '10.254.100.253'})['office']['office_mode'] is True
    assert request('office', {'office_mode': False})['office']['office_host'] == '10.254.100.253'
    state = store.read().networks['office']
    assert state.office_mode is False and state.office_host == '10.254.100.253'
    snapshot = app.snapshot()['networks'][0]
    assert snapshot['office_mode'] is False and snapshot['office_host'] == '10.254.100.253'
    for bad in ({}, {'office_mode': 1}, {'office_host': '8.8.8.8'},
                {'office_host': '::1'}, {'office_host': '10.1.1.1;cmd'},
                {'config': 'secret'}, {'office_mode': 'true'}, []):
        assert request('office', bad) == {'ok': False, 'error': 'invalid request'}
    assert request('../office', {'office_mode': True})['ok'] is False
    assert request('missing', {'office_mode': True}) == {'ok': False, 'error': 'network setting unavailable'}
    assert request('office', {'office_mode': True}, path='secret')['ok'] is False
    backend.fail_write = True
    assert request('office', {'office_mode': True}) == {'ok': False, 'error': 'network setting unavailable'}
    assert app.snapshot()['networks'][0]['office_mode'] is False
    assert store.read().networks['office'].office_mode is False
    app.close()


def test_invalid_legacy_office_host_not_disclosed_or_enabled():
    from cslvpn_client.service_runtime import ServiceApplication
    state = fixture()
    state.networks['office'].office_host = 'fake-secret-not-an-address'
    app = ServiceApplication(ServiceProfileStore(Backend(), lambda: state))
    snapshot = app.snapshot()
    assert snapshot['networks'][0]['office_host'] == ''
    assert 'fake-secret' not in str(snapshot)
    with pytest.raises(ValueError):
        app.update_network_office('office', {'office_mode': True})
    assert app.update_network_office('office', {'office_mode': False})['office_mode'] is False
    app.close()


def test_full_service_snapshot_with_office_fields_fits_ipc_frame():
    from cslvpn_client.service_protocol import MAX_MESSAGE, response_for
    from cslvpn_client.service_runtime import ServiceApplication
    state = ClientState()
    for i in range(8):
        slug = str(i) + 'a' * 31
        state.networks[slug] = NetworkProfile(slug=slug, name='🛡' * 100,
                                              member_id=i + 1, agent_token='test-token',
                                              vpn_ip='2001:db8:ffff:ffff:ffff:ffff:ffff:ffff',
                                              network_cidr='2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128')
    app = ServiceApplication(ServiceProfileStore(Backend(), lambda: state))
    data = response_for(b'{"version":1,"method":"app_snapshot"}', app.snapshot, application=app)
    assert len(data) <= MAX_MESSAGE
    assert json.loads(data)['ok'] is True
    assert b'test-token' not in data
    app.close()


def test_network_protocol_rpc_is_restricted_persistent_and_rollback_safe():
    from cslvpn_client.service_protocol import response_for
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.settings import PROTOCOLS
    backend = Backend()
    state = fixture()
    state.networks['office'].configs = {}
    store = ServiceProfileStore(backend, lambda: state)
    app = ServiceApplication(store)
    def request(slug, protocol, **extra):
        raw = json.dumps({'version': 1, 'method': 'set_network_protocol',
                          'slug': slug, 'protocol': protocol, **extra}).encode()
        return json.loads(response_for(raw, app.snapshot, application=app))
    try:
        capabilities = json.loads(response_for(b'{"version":1,"method":"status"}', app.snapshot, application=app))['capabilities']
        assert 'set_network_protocol' in capabilities
        for protocol, _label in PROTOCOLS:
            assert request('office', protocol)['protocol'] == protocol
            assert store.read().networks['office'].protocol == protocol
            assert app.snapshot()['networks'][0]['protocol'] == protocol
        old = store.read().networks['office'].protocol
        for slug, protocol in [('../office', 'wireguard'), ('office', '../evil'),
                               ('office', None), ('office', 1), ('office', True)]:
            assert request(slug, protocol) == {'ok': False, 'error': 'invalid request'}
        assert request('office', 'wireguard', extra='no')['ok'] is False
        assert request('missing', 'wireguard')['ok'] is False
        unregistered = NetworkProfile(slug='unregistered')
        app._core.state.networks['unregistered'] = unregistered
        assert request('unregistered', 'wireguard')['ok'] is False
        del app._core.state.networks['unregistered']
        session = app._core.sessions['office']
        session.busy = True
        assert request('office', 'wireguard')['ok'] is False
        session.busy = False
        session.status.state = 'connected'
        assert request('office', 'wireguard')['ok'] is False
        session.status.state = 'idle'
        # WireGuard-only: тот же протокол — идемпотентный успех без записи на диск.
        assert request('office', 'wireguard')['ok'] is True
        # Незнакомый протокол отвергается до любых изменений.
        assert request('office', 'softether-sstp') == {'ok': False, 'error': 'invalid request'}
        assert store.read().networks['office'].protocol == old
        assert app._core.state.networks['office'].protocol == old
    finally:
        app.close()


def test_available_protocols_match_stored_configs_and_never_disclose_fields():
    from cslvpn_client.service_runtime import ServiceApplication
    state = fixture()
    state.networks['office'].network_cidr = '10.93.0.4/24'
    state.networks['office'].configs['bad-secret-name'] = {'config': 'fake-secret'}
    app = ServiceApplication(ServiceProfileStore(Backend(), lambda: state))
    try:
        network = app.snapshot()['networks'][0]
        assert network['protocol_mask'] == 1
        assert network['network_cidr'] == '10.93.0.0/24'
        assert 'fake-secret' not in str(network) and 'bad-secret-name' not in str(network)
        # L2TP удалён из продукта: смена протокола на него отвергается как
        # неизвестное значение (проверка в начале метода, до изменений).
        with pytest.raises(ValueError):
            app.update_network_protocol('office', 'l2tp-ipsec')
        assert app.update_network_protocol('office', 'wireguard') == 'wireguard'
        app._core.state.networks['office'].network_cidr = 'not a network secret'
        assert app.snapshot()['networks'][0]['network_cidr'] == ''
    finally:
        app.close()


def test_protocol_bit_assignments_are_stable_for_service_gui_upgrades():
    """Биты 2..32 зарезервированы за удалёнными протоколами и не переиспользуются."""
    from cslvpn_client.service_runtime import PROTOCOL_BITS
    assert PROTOCOL_BITS == {'wireguard': 1}


def test_remove_inactive_profile_is_durable_and_recovery_aware():
    from cslvpn_client.service_protocol import response_for, response_for_unprivileged
    from cslvpn_client.service_runtime import ServiceApplication

    class DurableBackend(Backend):
        def write_durable(self, value):
            self.write(value)

    class Journal:
        record = None
        def pending(self): return self.record

    backend = DurableBackend()
    store = ServiceProfileStore(backend, fixture)
    journal = Journal()
    app = ServiceApplication(store, enrollment_journal=journal)
    def request(method, **fields):
        return json.loads(response_for(json.dumps({'version': 1, 'method': method, **fields}).encode(),
                                       app.snapshot, application=app))
    try:
        assert 'remove_inactive_network' in request('status')['capabilities']
        raw = b'{"version":1,"method":"remove_inactive_network","slug":"office"}'
        assert json.loads(response_for_unprivileged(raw, app.snapshot))['ok'] is False
        assert request('remove_inactive_network', slug='../bad')['ok'] is False
        assert request('remove_inactive_network', slug='office', path='evil')['ok'] is False
        journal.record = {'network': 'office'}
        assert request('remove_inactive_network', slug='office')['ok'] is False
        assert 'office' in store.read().networks
        journal.record = None
        session = app._core.sessions['office']
        session.busy = True
        assert request('remove_inactive_network', slug='office')['ok'] is False
        session.busy = False
        assert request('remove_inactive_network', slug='office')['removed'] is True
        assert 'office' not in store.read().networks and 'office' not in app._core.sessions
        assert 'fake-token' not in backend.value.decode()
        assert request('remove_inactive_network', slug='office')['ok'] is False
    finally:
        app.close()


def test_failed_durable_removal_is_fail_closed():
    from cslvpn_client.service_runtime import ServiceApplication
    class DurableBackend(Backend):
        def write_durable(self, value):
            self.value = value  # uncertain outcome: write occurred before error
            raise OSError('flush failed')
    backend = DurableBackend()
    store = ServiceProfileStore(backend, fixture)
    app = ServiceApplication(store)
    try:
        with pytest.raises(OSError):
            app.remove_inactive_network('office')
        assert not store.healthy
        assert 'office' in app._core.state.networks
        with pytest.raises(RuntimeError):
            app.snapshot()
    finally:
        app.close()


@pytest.mark.parametrize('bad', [
    '{"server":"https://one","server":"https://two"}',
    '{"networks":{"office":{"slug":"other","agent_token":"secret"}}}',
    '{"networks":{"office":{"slug":"office","future_secret":"secret"}}}',
    '{"networks":{"office":null}}',
    '{"networks":[]}',
    '{"networks":{},"agent_token":"secret"}',
    '{"networks":{"office":{}},"agent_token":"secret","network_slug":"old"}',
    '{"network_slug":"old","agent_token":"secret","configs":"bad"}',
    '{"future_field":"secret"}',
    '{"networks":{},"peers_interval":NaN}',
])
def test_unsafe_legacy_shapes_do_not_publish_any_profile(tmp_path, bad):
    source = tmp_path / 'client.json'
    source.write_text(bad, encoding='utf-8')
    backend = Backend()
    with pytest.raises(ValueError):
        ServiceProfileStore(backend, lambda: load_client_state(source))
    assert backend.value is None and backend.writes == 0
    assert source.read_text(encoding='utf-8') == bad


def test_complete_single_network_legacy_profile_still_migrates(tmp_path):
    source = tmp_path / 'client.json'
    source.write_text(json.dumps({'network_slug': 'old', 'network_name': 'Old',
        'member_id': 7, 'agent_token': 'secret', 'configs': {'wireguard': {'config': 'key'}}}),
        encoding='utf-8')
    store = ServiceProfileStore(Backend(), lambda: load_client_state(source))
    assert store.read().networks['old'].agent_token == 'secret'
    assert store.read().networks['old'].configs['wireguard']['config'] == 'key'


def test_runtime_protocol_capabilities_do_not_advertise_unimplemented_drivers(monkeypatch):
    """Драйвер объявляет только WireGuard; всё остальное отвергается."""
    from cslvpn_client.service_runtime import ServiceApplication
    state = fixture()
    state.auto_connect = False
    state.networks['office'].configs = {p: {'config': 'test'} for p in (
        'wireguard', 'softether-sstp', 'l2tp-ipsec')}
    class Driver:
        supported_protocols = frozenset(('wireguard',))
        def connect(self, *_): pytest.fail('unexpected connect')
        def disconnect(self, *_): pytest.fail('unexpected disconnect')
        def alive(self, *_): pytest.fail('unexpected health query')
    class Api:
        def networks(self): return [{'slug': 'other', 'name': 'Other', 'cidr': '10.94.0.0/24',
            'protocols': ['wireguard']}]
    monkeypatch.setattr('cslvpn_client.service_runtime._service_api', lambda *a, **kw: Api())
    app = ServiceApplication(ServiceProfileStore(Backend(), lambda: state), tunnel_driver=Driver())
    try:
        assert app.snapshot()['networks'][0]['protocol_mask'] == 1
        assert app._discover_networks('https://example.test')['networks'][0]['protocols'] == ['wireguard']
        for dead in ('softether-sstp', 'l2tp-ipsec', 'softether-openvpn', 'softether-udp'):
            with pytest.raises(ValueError):
                app.update_network_protocol('office', dead)
        assert app.update_network_protocol('office', 'wireguard') == 'wireguard'
        app._core.state.networks['office'].protocol = 'softether-udp'
        with pytest.raises(RuntimeError): app.set_tunnel_desired('office', True)
    finally:
        app.close()

