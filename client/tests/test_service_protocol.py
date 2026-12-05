"""Protocol parsing stays deterministic, bounded and incapable of arbitrary RPC."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cslvpn_client.service_protocol import MAX_MESSAGE, response_for


def invoke(payload):
    return json.loads(response_for(payload))


def test_status_only():
    result = invoke(b'{"version":1,"method":"status"}')
    assert result == {"ok": True, "version": 1, "service": "running", "capabilities": ["status"]}


def test_malformed_and_unrecognised_never_echo_data():
    for bad in (b'', b'\xff', b'{}', b'[]', b'{',
                b'{"version":1,"method":"run","secret":"test-secret"}',
                b'{"version":true,"method":"status"}',
                b'{"version":2,"method":"status"}',
                b'{"version":1,"method":"status","method":"status"}',
                b'x' * (MAX_MESSAGE + 1),
                b'[' * 2000 + b']' * 2000):
        result = response_for(bad)
        assert json.loads(result) == {"ok": False, "error": "invalid request"}
        assert b'test-secret' not in result


def test_transport_rejects_non_windows():
    if sys.platform.startswith('win'):
        return
    import pytest
    from cslvpn_client.service_pipe import query_status
    with pytest.raises(RuntimeError, match='Windows'):
        query_status()


def test_redacted_snapshot_and_no_arbitrary_rpc(tmp_path):
    from cslvpn_client.service_app import application_snapshot
    from cslvpn_client.settings import ClientState, NetworkProfile

    state = ClientState(auto_connect=True)
    state.networks['test'] = NetworkProfile(
        slug='test', name='Office', protocol='wireguard', vpn_ip='10.93.0.4',
        member_id=4, agent_token='super-secret-token',
        configs={'wireguard': {'config': 'PrivateKey = very-secret-key'}})
    path = tmp_path / 'client.json'
    state.save(path)
    result = response_for(b'{"version":1,"method":"app_snapshot"}', lambda: application_snapshot(path))
    assert b'super-secret-token' not in result and b'very-secret-key' not in result
    app = json.loads(result)['app']
    assert app['total_networks'] == 1 and app['networks'][0] == {
        'slug': 'test', 'name': 'Office', 'protocol': 'wireguard',
        'vpn_ip': '10.93.0.4', 'enrolled': True, 'auto_connect': True}
    assert json.loads(response_for(b'{"version":1,"method":"app_snapshot","path":"/etc/passwd"}',
                                   lambda: application_snapshot(path)))['ok'] is False


def test_invalid_and_large_state_reports_error_without_secrets(tmp_path):
    from cslvpn_client.service_app import MAX_STATE_BYTES, application_snapshot

    path = tmp_path / 'client.json'
    path.write_text('{"agent_token":"secret"', encoding='utf-8')
    msg = response_for(b'{"version":1,"method":"app_snapshot"}', lambda: application_snapshot(path))
    assert json.loads(msg) == {'ok': False, 'error': 'application state unavailable'}
    assert b'secret' not in msg
    path.write_bytes(b' ' * (MAX_STATE_BYTES + 1))
    msg = response_for(b'{"version":1,"method":"app_snapshot"}', lambda: application_snapshot(path))
    assert json.loads(msg)['ok'] is False


def test_snapshot_size_bounded_with_unicode(tmp_path):
    from cslvpn_client.service_app import application_snapshot
    from cslvpn_client.settings import ClientState, NetworkProfile

    state = ClientState()
    for i in range(12):
        slug = str(i) + '🛡' * 100
        state.networks[slug] = NetworkProfile(slug=slug, name='🛡' * 100, vpn_ip='10.93.0.4')
    path = tmp_path / 'client.json'
    state.save(path)
    msg = response_for(b'{"version":1,"method":"app_snapshot"}', lambda: application_snapshot(path))
    assert len(msg) <= MAX_MESSAGE
    payload = json.loads(msg)
    assert payload['ok'] and payload['app']['total_networks'] == 12
    assert payload['app']['truncated'] is True and len(payload['app']['networks']) == 8


def test_service_preferences_validate_and_commit_only_after_write():
    import pytest
    from cslvpn_client.service_preferences import Preferences, DEFAULTS

    class Backend:
        value = None
        fail = False
        def read(self):
            return self.value
        def write(self, value):
            if self.fail:
                raise OSError('write failed')
            self.value = dict(value)

    backend = Backend()
    prefs = Preferences(backend)
    assert prefs.get() == DEFAULTS
    assert prefs.update({'notifications': False}) == {'notifications': False, 'minimize_to_tray': True}
    assert Preferences(backend).get()['notifications'] is False
    for bad in ({}, {'path': 'x'}, {'notifications': 1}, {'notifications': 'false'}, []):
        with pytest.raises(ValueError):
            prefs.update(bad)
    backend.fail = True
    with pytest.raises(OSError):
        prefs.update({'notifications': True})
    assert prefs.get()['notifications'] is False


def test_preference_protocol_is_strict_and_returns_no_exceptions():
    from cslvpn_client.service_preferences import Preferences

    class Backend:
        value = None
        def read(self): return self.value
        def write(self, value): self.value = dict(value)

    prefs = Preferences(Backend())
    def request(method, **kwargs):
        payload = json.dumps({'version': 1, 'method': method, **kwargs}).encode()
        return json.loads(response_for(payload, preferences=prefs))
    assert request('get_preferences')['preferences']['notifications'] is True
    assert request('set_preferences', changes={'notifications': False})['preferences']['notifications'] is False
    for bad in ({'notifications': 'false'}, {'notifications': 1},
                {'path': 'C:\\sensitive'}, {}, ['notifications']):
        result = request('set_preferences', changes=bad)
        assert result == {'ok': False, 'error': 'invalid request'}
    assert request('get_preferences', extra='secret')['ok'] is False


def test_preferences_migrate_old_flags_once_and_remain_durable():
    from cslvpn_client.service_preferences import Preferences, initial_preferences
    from cslvpn_client.settings import ClientState
    class Backend:
        value = None
        def read(self): return self.value
        def write(self, value): self.value = dict(value)
    backend = Backend()
    old = ClientState(notifications=False, minimize_to_tray=True)
    assert Preferences(backend, initial=initial_preferences(old)).get()['notifications'] is False
    old.notifications = True
    assert Preferences(backend, initial=initial_preferences(old)).get()['notifications'] is False


def test_preference_initialization_is_lazy_and_fail_closed():
    import pytest
    from cslvpn_client.service_preferences import Preferences

    class Backend:
        def __init__(self, value): self.value = value
        def read(self): return self.value
        def write(self, value): self.value = dict(value)

    def broken_profile():
        raise ValueError("broken profile")

    saved = {'notifications': False, 'minimize_to_tray': True}
    assert Preferences(Backend(saved), initial=broken_profile).get() == saved
    fresh = Backend(None)
    with pytest.raises(ValueError, match='broken profile'):
        Preferences(fresh, initial=broken_profile)
    assert fresh.value is None


def test_pipe_readiness_after_creation_and_cleanup(monkeypatch):
    import ctypes as c
    import threading
    from types import SimpleNamespace
    from cslvpn_client import service_pipe as pipe

    calls = []
    stop = threading.Event()
    kernel = SimpleNamespace(
        CreateNamedPipeW=lambda *args: calls.append('create') or 123,
        LocalFree=lambda *args: None,
        CloseHandle=lambda handle: calls.append(('close', handle)),
    )
    advapi = SimpleNamespace(
        ConvertStringSecurityDescriptorToSecurityDescriptorW=lambda *args: True,
    )
    monkeypatch.setattr(pipe, '_win', lambda: (kernel, advapi))

    def ready():
        calls.append('ready')
        stop.set()
    pipe.run_pipe(stop, ready=ready)
    assert calls == ['create', 'ready', ('close', 123)]

    calls.clear()
    stop.clear()
    kernel.CreateNamedPipeW = lambda *args: calls.append('create') or c.c_void_p(-1).value
    monkeypatch.setattr(c, 'get_last_error', lambda: 5, raising=False)
    import pytest
    with pytest.raises(OSError):
        pipe.run_pipe(stop, ready=ready)
    assert calls == ['create']


def test_unprivileged_pipe_dispatch_is_strictly_read_only():
    from cslvpn_client.service_protocol import response_for_unprivileged
    calls = []
    def snapshot():
        calls.append('snapshot')
        return {'networks': []}
    assert json.loads(response_for_unprivileged(b'{"version":1,"method":"status"}', snapshot)) == {
        'ok': True, 'version': 1, 'service': 'running', 'capabilities': ['status', 'app_snapshot']}
    assert json.loads(response_for_unprivileged(b'{"version":1,"method":"app_snapshot"}', snapshot))['app'] == {'networks': []}
    for raw in (b'{"version":1,"method":"set_server","server":"https://bad.test"}',
                b'{"version":1,"method":"start_enrollment"}',
                b'{"version":1,"method":"set_app_settings"}',
                b'{"version":1,"method":"status","method":"app_snapshot"}',
                b'{"version":true,"method":"status"}',
                b'{"version":1,"method":"status","extra":"x"}',
                b'{"version":1,"method":[]}', b'\xff'):
        assert json.loads(response_for_unprivileged(raw, snapshot)) == {'ok': False, 'error': 'invalid request'}
    assert calls == ['snapshot']


def test_local_reader_pipe_acl_grants_minimum_open_rights():
    from cslvpn_client.service_pipe import PIPE_CLIENT_ACCESS, PIPE_SDDL_LOCAL_READERS
    # CreateFile requires FILE_READ_ATTRIBUTES as well as the explicit data
    # and mode rights. Never grant the FILE_CREATE_PIPE_INSTANCE bit.
    assert PIPE_CLIENT_ACCESS == 0x00120183
    assert not PIPE_CLIENT_ACCESS & 0x4
    assert PIPE_SDDL_LOCAL_READERS.startswith('O:SY')
    assert '(A;;0x00120183;;;AU)' in PIPE_SDDL_LOCAL_READERS
