"""Crash-safe prerequisites only: no actual enrollment is enabled here."""
import json
import threading

import pytest

from cslvpn_client.service_enrollment import (EnrollmentJournal, EnrollmentPending,
                                               MAX_JOURNAL_BYTES, _decode)


class Backend:
    def __init__(self, value=None):
        self.value = value
        self.fail_before = False
        self.fail_after = False
    def read(self):
        return self.value
    def write(self, raw):
        if self.fail_before:
            raise OSError('write failed')
        self.value = raw
        if self.fail_after:
            raise OSError('flush failed after write')
    def delete(self):
        if self.fail_before:
            raise OSError('delete failed')
        self.value = None
        if self.fail_after:
            raise OSError('flush failed after deletion')


def test_intent_precedes_network_and_survives_restart_without_secrets():
    backend = Backend()
    journal = EnrollmentJournal(backend)
    intent = journal.begin('https://vpn.example/', 'office')
    assert intent['server'] == 'https://vpn.example' and intent['network'] == 'office'
    assert len(intent['id']) == 32
    assert b'token' not in backend.value and b'password' not in backend.value
    restarted = EnrollmentJournal(backend)
    assert restarted.pending() == intent
    with pytest.raises(EnrollmentPending):
        restarted.begin('https://other.example', 'other')
    # No unauthenticated/GUI reset exists. finish is only a future internal
    # primitive after verified profile persistence or explicit reconciliation.
    with pytest.raises(EnrollmentPending):
        restarted.finish({**intent, 'id': 'a' * 32})
    assert restarted.pending() == intent
    restarted.finish(intent)
    assert EnrollmentJournal(backend).pending() is None


def test_failure_after_write_cannot_allow_blind_retry():
    backend = Backend()
    journal = EnrollmentJournal(backend)
    backend.fail_after = True
    with pytest.raises(OSError):
        journal.begin('https://example.test', 'office')
    backend.fail_after = False
    assert journal.pending()['network'] == 'office'
    with pytest.raises(EnrollmentPending):
        journal.begin('https://example.test', 'office')


def test_failure_before_write_prevents_post_and_delete_failure_keeps_marker():
    backend = Backend()
    journal = EnrollmentJournal(backend)
    backend.fail_before = True
    with pytest.raises(OSError):
        journal.begin('https://example.test', 'office')
    assert journal.pending() is None
    backend.fail_before = False
    intent = journal.begin('https://example.test', 'office')
    backend.fail_before = True
    with pytest.raises(OSError):
        journal.finish(intent)
    assert EnrollmentJournal(backend).pending() == intent
    with pytest.raises(EnrollmentPending):
        journal.begin('https://example.test', 'office')


def test_malformed_future_duplicate_or_unbounded_intent_never_overwritten():
    valid = {'version': 1, 'id': 'a' * 32, 'server': 'https://example.test', 'network': 'office', 'protocol': 'wireguard'}
    invalid = [b'', b'\xff', b'{}', b'x' * (MAX_JOURNAL_BYTES + 1),
               b'{"version":1,"version":1}',
               json.dumps({**valid, 'version': 2}).encode(),
               json.dumps({**valid, 'server': 'https://user:pass@example.test'}).encode(),
               json.dumps({**valid, 'password': 'fake-secret'}).encode(),
               json.dumps({**valid, 'network': '../office'}).encode()]
    for raw in invalid:
        backend = Backend(raw)
        with pytest.raises(ValueError):
            EnrollmentJournal(backend)
        assert backend.value == raw
        with pytest.raises(ValueError):
            _decode(raw)
    journal = EnrollmentJournal(Backend())
    for url, slug in [('http://public.example', 'office'), ('https://user:pass@example.test', 'office'),
                      ('https://example.test', '../office'), ('https://example.test', 'x' * 33)]:
        with pytest.raises(ValueError):
            journal.begin(url, slug)


def test_concurrent_begins_do_not_create_two_intents():
    backend = Backend()
    journal = EnrollmentJournal(backend)
    barrier = threading.Barrier(3)
    outcomes = []
    def start(slug):
        barrier.wait()
        try:
            outcomes.append(journal.begin('https://example.test', slug))
        except EnrollmentPending:
            outcomes.append('blocked')
    threads = [threading.Thread(target=start, args=(name,)) for name in ('one', 'two')]
    for thread in threads: thread.start()
    barrier.wait()
    for thread in threads: thread.join(timeout=2)
    assert all(not thread.is_alive() for thread in threads)
    assert len(outcomes) == 2 and outcomes.count('blocked') == 1
    record = next(outcome for outcome in outcomes if isinstance(outcome, dict))
    assert journal.pending() == record


def good_response():
    return {'network': {'slug': 'office', 'name': 'Office', 'cidr': '10.93.0.0/24'},
            'member_id': 7, 'agent_token': 'agent-secret-token', 'vpn_ip': '10.93.0.4',
            'active_protocol': 'wireguard',
            'configs': {'wireguard': {'protocol': 'wireguard', 'filename': 'test.conf',
                                      'config': '[Interface]\nPrivateKey = fake-secret-key\n',
                                      'description': 'WireGuard', 'extra': 'not copied'}},
            'protocol_info': {'wireguard': {'network_cidr': '10.93.0.0/24', 'port': 51820,
                                           'label': 'WireGuard', 'transport': 'udp',
                                           'secret': 'not copied'}},
            'speedtest_url': 'http://10.93.0.1:8000', 'extra_secret': 'not copied'}


def test_enrollment_response_is_bounded_validated_and_never_leaks_extras():
    import copy
    from cslvpn_client.service_enrollment import profile_from_response, validate_enrollment_request
    good = good_response()
    p = profile_from_response(good, 'office', 'wireguard')
    assert p.enrolled and p.network_cidr == '10.93.0.0/24' and p.vpn_ip == '10.93.0.4'
    assert 'not copied' not in str(p) and not p.speedtest_url
    assert validate_enrollment_request('office', 'wireguard', 'invite', 'a@example.test', 'password')
    for args in [('office', 'wireguard', 'x' * 129, '', ''),
                 ('../office', 'wireguard', '', '', ''), ('office', 'nope', '', '', ''),
                 ('office', 'wireguard', '', '\n', ''), ('office', 'wireguard', '', '', None)]:
        with pytest.raises(ValueError): validate_enrollment_request(*args)
    for change in [lambda r: r['network'].update(slug='other'),
                   lambda r: r.update(member_id=True), lambda r: r.update(vpn_ip='192.168.1.1'),
                   lambda r: r.update(active_protocol='l2tp-ipsec'),
                   lambda r: r.update(configs={}),
                   lambda r: r['configs']['wireguard'].update(config='no private key'),
                   lambda r: r['configs']['wireguard'].update(config='PrivateKey = '),
                   lambda r: r['configs']['wireguard'].update(config='PrivateKey = <not-issued>'),
                   lambda r: r['configs']['wireguard'].update(config='PrivateKey = a\nPrivateKey = b'),
                   lambda r: r['protocol_info']['wireguard'].update(port=99999)]:
        bad = copy.deepcopy(good)
        change(bad)
        with pytest.raises(ValueError): profile_from_response(bad, 'office', 'wireguard')


def test_ambiguous_durable_write_poison_store_until_reopen():
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.settings import ClientState
    class ProfileBackend:
        def __init__(self): self.value = None
        def read(self): return self.value
        def write(self, raw): self.value = raw
        def write_durable(self, raw):
            self.value = raw  # simulate write that succeeded but flush failed
            raise OSError('ambiguous')
    backend = ProfileBackend()
    store = ServiceProfileStore(backend, ClientState)
    state = store.read()
    state.server = 'https://new.example'
    with pytest.raises(OSError): store.replace_durable(state)
    assert not store.healthy
    with pytest.raises(RuntimeError): store.read()
    with pytest.raises(RuntimeError): store.replace(state)
    reopened = ServiceProfileStore(backend, lambda: (_ for _ in ()).throw(AssertionError()))
    assert reopened.read().server == 'https://new.example'


class ProfileBackend:
    def __init__(self):
        self.value = None
        self.fail_durable = False
        self.fail_after_write = False
    def read(self): return self.value
    def write(self, raw): self.value = raw
    def write_durable(self, raw):
        if self.fail_durable and not self.fail_after_write: raise OSError('disk failure')
        self.value = raw
        if self.fail_durable: raise OSError('ambiguous flush failure')


def new_app(profile_backend=None, journal_backend=None):
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.settings import ClientState
    profile_backend = profile_backend or ProfileBackend()
    journal_backend = journal_backend or Backend()
    store = ServiceProfileStore(profile_backend, lambda: ClientState(server='https://example.test'))
    return ServiceApplication(store, EnrollmentJournal(journal_backend)), profile_backend, journal_backend


def wait_enrollment(app, job):
    import time
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        status = app.enrollment_status(job)
        if status['state'] != 'running': return status
        time.sleep(.01)
    raise AssertionError('enrollment timed out')


def test_service_enrollment_commits_profile_then_clears_intent_without_echoing_secrets(monkeypatch):
    app, backend, journal_backend = new_app()
    calls = []
    class Api:
        def enroll(self, **kwargs):
            calls.append(kwargs)
            assert EnrollmentJournal(journal_backend).pending()['network'] == 'office'
            return good_response()
    monkeypatch.setattr('cslvpn_client.service_runtime._service_api', lambda *a, **kw: Api())
    try:
        job = app.start_enrollment('office', 'wireguard', 'invite-secret', 'a@example.test', 'master-secret')
        status = wait_enrollment(app, job)
        assert status == {'state': 'complete', 'result': {'outcome': 'complete'}}
        assert calls[0]['token'] == 'invite-secret' and calls[0]['master_password'] == 'master-secret'
        assert journal_backend.value is None
        stored = app._store.read().networks['office']
        assert stored.agent_token == 'agent-secret-token' and stored.vpn_ip == '10.93.0.4'
        assert app.snapshot()['networks'][0]['slug'] == 'office'
        assert 'secret' not in str(app.snapshot()) + str(status)
        assert 'master-secret' not in backend.value.decode() and 'invite-secret' not in backend.value.decode()
        with pytest.raises(RuntimeError): app.start_enrollment('office', 'wireguard', '', '', '')
    finally:
        app.close()


def test_uncertain_network_result_survives_restart_and_prevents_retry_or_server_change(monkeypatch):
    app, profile, journal = new_app()
    class Api:
        def enroll(self, **kwargs): raise OSError('master-secret server response')
    monkeypatch.setattr('cslvpn_client.service_runtime._service_api', lambda *a, **kw: Api())
    job = app.start_enrollment('office', 'wireguard', '', '', 'master-secret')
    status = wait_enrollment(app, job)
    assert status['result'] == {'outcome': 'recovery_required'}
    assert 'master-secret' not in str(status) and b'master-secret' not in journal.value
    assert app.enrollment_recovery() == {'state': 'recovery_required', 'network': 'office'}
    with pytest.raises(EnrollmentPending): app.start_enrollment('other', 'wireguard', '', '', '')
    with pytest.raises(RuntimeError): app.set_server('https://other.test')
    with pytest.raises(RuntimeError): app.acknowledge_saved_enrollment()
    app.close()
    reopened, _, _ = new_app(profile, journal)
    try:
        assert reopened.enrollment_recovery()['state'] == 'recovery_required'
        with pytest.raises(EnrollmentPending): reopened.start_enrollment('office', 'wireguard', '', '', '')
    finally:
        reopened.close()


def test_ambiguous_profile_write_fails_closed_and_saved_profile_can_be_reconciled(monkeypatch):
    app, profile, journal = new_app()
    class Api:
        def enroll(self, **kwargs): return good_response()
    monkeypatch.setattr('cslvpn_client.service_runtime._service_api', lambda *a, **kw: Api())
    profile.fail_durable = profile.fail_after_write = True
    job = app.start_enrollment('office', 'wireguard', '', '', '')
    import time
    deadline = time.monotonic() + 3
    while app._store.healthy:
        assert time.monotonic() < deadline
        time.sleep(.01)
    with pytest.raises(RuntimeError): app.snapshot()
    with pytest.raises(RuntimeError): app.update_settings({'auto_connect': False})
    assert EnrollmentJournal(journal).pending()['network'] == 'office'
    app.close()
    profile.fail_durable = False
    reopened, _, _ = new_app(profile, journal)
    try:
        assert reopened.enrollment_recovery() == {'state': 'saved', 'network': 'office'}
        assert reopened.acknowledge_saved_enrollment() == {'state': 'clear'}
        assert EnrollmentJournal(journal).pending() is None
        assert reopened.snapshot()['networks'][0]['slug'] == 'office'
    finally:
        reopened.close()


def test_shutdown_does_not_commit_late_network_response(monkeypatch):
    app, profile, journal = new_app()
    arrived, release, finished = threading.Event(), threading.Event(), threading.Event()
    class Api:
        def enroll(self, **kwargs):
            arrived.set()
            assert release.wait(3)
            return good_response()
    monkeypatch.setattr('cslvpn_client.service_runtime._service_api', lambda *a, **kw: Api())
    job = app.start_enrollment('office', 'wireguard', '', '', '')
    assert job and arrived.wait(2)
    original = profile.value
    app.close()
    release.set()
    # Join the CI/test worker by observing the pool, not by sleeping blindly.
    import time
    deadline = time.monotonic() + 3
    while True:
        with app._enrollment_jobs._lock:
            if app._enrollment_jobs._active == 0:
                break
        assert time.monotonic() < deadline
        time.sleep(.01)
    assert profile.value == original
    assert EnrollmentJournal(journal).pending()['network'] == 'office'


def test_enrollment_ipc_is_strict_and_redacts_secrets(monkeypatch):
    from cslvpn_client.service_protocol import response_for
    app, _profile, _journal = new_app()
    class Api:
        def enroll(self, **kwargs): return good_response()
    monkeypatch.setattr('cslvpn_client.service_runtime._service_api', lambda *a, **kw: Api())
    def request(method, **args):
        return json.loads(response_for(json.dumps({'version': 1, 'method': method, **args}).encode(),
                                       app.snapshot, application=app))
    try:
        assert 'start_enrollment' in request('status')['capabilities']
        args = {'slug': 'office', 'protocol': 'wireguard', 'token': 'fake-invite-secret',
                'email': '', 'password': 'fake-password-secret'}
        for malformed in ({**args, 'path': 'evil'}, {k: v for k, v in args.items() if k != 'password'},
                          {**args, 'slug': '../evil'}, {**args, 'password': 123}):
            result = request('start_enrollment', enrollment=malformed)
            assert result == {'ok': False, 'error': 'invalid request'}
            assert 'secret' not in str(result)
        assert request('start_enrollment', enrollment=args, extra='x')['ok'] is False
        started = request('start_enrollment', enrollment=args)
        assert started['ok'] and 'secret' not in str(started)
        result = wait_enrollment(app, started['job_id'])
        assert result['result'] == {'outcome': 'complete'}
        assert request('enrollment_status', job_id=started['job_id'])['job'] == result
        assert request('enrollment_recovery')['recovery'] == {'state': 'clear'}
        assert request('acknowledge_saved_enrollment') == {'ok': False, 'error': 'enrollment unavailable'}
        assert request('enrollment_status', job_id='../bad')['ok'] is False
    finally:
        app.close()


def test_service_enrollment_against_local_demo_server(monkeypatch):
    """Exercise actual server bundle, but refuse to mutate any non-loopback server."""
    import ipaddress
    import os
    import urllib.parse
    import uuid
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.settings import ClientState
    server = os.getenv('CSLVPN_TEST_SERVER', 'http://127.0.0.1:8000').rstrip('/')
    parsed = urllib.parse.urlsplit(server)
    try:
        loopback = ipaddress.ip_address(parsed.hostname).is_loopback
    except (ValueError, TypeError):
        loopback = False
    if not loopback:
        pytest.skip('refusing to register a device on a non-loopback server')
    profile_backend, journal_backend = ProfileBackend(), Backend()
    store = ServiceProfileStore(profile_backend, lambda: ClientState(server=server))
    app = ServiceApplication(store, EnrollmentJournal(journal_backend))
    monkeypatch.setattr('cslvpn_client.settings.device_id', lambda: str(uuid.uuid4()))
    try:
        password = os.getenv('CSLVPN_TEST_PASSWORD', 'CSL-OFFICE-2026')
        job = app.start_enrollment('ofis-minsk', 'wireguard', '', '', password)
        status = wait_enrollment(app, job)
        assert status == {'state': 'complete', 'result': {'outcome': 'complete'}}
        profile = store.read().networks['ofis-minsk']
        assert profile.enrolled and profile.vpn_ip in profile.configs['wireguard']['config']
        assert app.enrollment_recovery() == {'state': 'clear'}
        assert password not in str(status) + str(app.snapshot())
    finally:
        app.close()


def test_unsupported_protocol_is_rejected_before_enrollment_intent_or_api(monkeypatch):
    from cslvpn_client.service_profile import ServiceProfileStore
    from cslvpn_client.service_runtime import ServiceApplication
    from cslvpn_client.settings import ClientState
    class Driver:
        supported_protocols = frozenset(('wireguard',))
        def connect(self, *_): pytest.fail('unexpected connect')
        def disconnect(self, *_): pytest.fail('unexpected disconnect')
        def alive(self, *_): pytest.fail('unexpected health query')
    class Api:
        def enroll(self, **kwargs): pytest.fail('unexpected enrollment request')
    monkeypatch.setattr('cslvpn_client.service_runtime._service_api', lambda *a, **kw: Api())
    journal_backend = Backend()
    app = ServiceApplication(ServiceProfileStore(ProfileBackend(), lambda: ClientState(server='https://example.test')),
                             EnrollmentJournal(journal_backend), tunnel_driver=Driver())
    try:
        # Валидация IPC отвергает не-WireGuard ещё до записи намерения.
        with pytest.raises(ValueError):
            app.start_enrollment('office', 'softether-openvpn', '', '', 'secret')
        assert journal_backend.value is None and not app._core.state.networks
    finally:
        app.close()


def test_repeat_registration_is_blocked_before_intent_or_network_and_preserves_old_profile(monkeypatch):
    from cslvpn_client.service_profile import _encode
    from cslvpn_client.settings import ClientState, NetworkProfile
    old = ClientState(server='https://example.test')
    old.networks['office'] = NetworkProfile(slug='office', member_id=23, agent_token='fake-old-token',
                                           configs={'wireguard': {'config': 'fake-old-private-key'}})
    original = _encode(old)
    profile_backend, journal_backend = ProfileBackend(), Backend()
    profile_backend.value = original
    app, _, _ = new_app(profile_backend, journal_backend)
    monkeypatch.setattr('cslvpn_client.service_runtime._service_api',
                        lambda *args, **kwargs: pytest.fail('repeat registration must not send a request'))
    try:
        with pytest.raises(RuntimeError, match='network unavailable'):
            app.start_enrollment('office', 'wireguard', '', '', '')
        assert journal_backend.value is None
        assert profile_backend.value == original
        assert app._store.read().networks['office'].member_id == 23
    finally:
        app.close()
