"""Non-blocking bounded discovery for the isolated service runtime."""
import io
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cslvpn_client.api import ApiError, MAX_JSON_RESPONSE_BYTES, ServerApi
from cslvpn_client.service_jobs import DiscoveryJobs, JobUnavailable, MAX_JOBS
from cslvpn_client.service_profile import ServiceProfileStore
from cslvpn_client.service_protocol import response_for
from cslvpn_client.service_runtime import ServiceApplication, _public_networks
from cslvpn_client.settings import ClientState


class Backend:
    def __init__(self): self.value = None
    def read(self): return self.value
    def write(self, raw): self.value = raw


def wait_job(jobs, job_id):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        value = jobs.get(job_id)
        if value['state'] != 'running':
            return value
        time.sleep(.01)
    raise AssertionError('job did not finish')


def test_jobs_are_bounded_nonblocking_and_forget_on_close():
    gate = threading.Event()
    jobs = DiscoveryJobs(lambda: (gate.wait(3), {'networks': []})[1])
    a, b = jobs.start(), jobs.start()
    assert a != b and jobs.get(a) == {'state': 'running'}
    with pytest.raises(JobUnavailable): jobs.start()
    with pytest.raises(ValueError): jobs.get('../token')
    jobs.close()
    with pytest.raises(JobUnavailable): jobs.get(a)
    with pytest.raises(JobUnavailable): jobs.start()
    gate.set()


def test_job_failures_are_redacted_and_results_are_independent():
    def fail(): raise RuntimeError('secret-in-error')
    jobs = DiscoveryJobs(fail)
    assert wait_job(jobs, jobs.start()) == {'state': 'error'}
    jobs.close()
    jobs = DiscoveryJobs(lambda: {'networks': [{'name': 'one'}]})
    job = jobs.start()
    result = wait_job(jobs, job)
    result['result']['networks'][0]['name'] = 'changed'
    assert jobs.get(job)['result']['networks'][0]['name'] == 'one'
    jobs.close()


def test_completed_results_expire_and_oldest_are_evicted():
    now = [100.0]
    jobs = DiscoveryJobs(lambda: {'networks': []}, clock=lambda: now[0])
    first = jobs.start()
    wait_job(jobs, first)
    for _ in range(MAX_JOBS):
        now[0] += 1
        wait_job(jobs, jobs.start())
    with pytest.raises(JobUnavailable): jobs.get(first)
    last = jobs.start()
    wait_job(jobs, last)
    now[0] += 121
    with pytest.raises(JobUnavailable): jobs.get(last)
    jobs.close()


def test_discovery_filters_fields_and_bounds_output():
    network = {'slug': 'office', 'name': 'N' * 100, 'cidr': '10.93.0.0/24',
               'protocols': ['wireguard', 'invalid'], 'requires_password': True,
               'agent_token': 'secret', 'config': 'secret-key'}
    public = _public_networks([network] * 10)
    assert len(public['networks']) == 8 and public['truncated'] is True
    assert public['networks'][0] == {'slug': 'office', 'name': 'N' * 32,
                                     'cidr': '10.93.0.0/24', 'protocols': ['wireguard'],
                                     'requires_password': True}
    assert 'secret' not in str(public)
    assert _public_networks([{'slug': '../bad'}]) == {'networks': [], 'truncated': True}


def test_service_discovery_via_real_local_http_and_strict_rpc():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            payload = json.dumps([{'slug': 'office', 'name': 'Office', 'cidr': '10.93.0.0/24',
                                   'protocols': ['wireguard'], 'agent_token': 'fake-secret'}]).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        def log_message(self, *_args): pass
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    app = None
    try:
        state = ClientState(server=f'http://127.0.0.1:{server.server_port}')
        app = ServiceApplication(ServiceProfileStore(Backend(), lambda: state))
        def request(method, **args):
            return json.loads(response_for(json.dumps({'version': 1, 'method': method, **args}).encode(),
                                           app.snapshot, application=app))
        started = request('start_discovery')
        assert started['ok'] is True
        deadline = time.monotonic() + 4
        while True:
            status = request('discovery_status', job_id=started['job_id'])['job']
            if status['state'] != 'running': break
            assert time.monotonic() < deadline
            # Status queries must not wait for network work.
            assert request('status')['service'] == 'running'
            time.sleep(.01)
        assert status['state'] == 'complete'
        assert status['result']['networks'][0]['slug'] == 'office'
        assert 'fake-secret' not in str(status)
        assert request('start_discovery', url='http://evil')['ok'] is False
        assert request('discovery_status', job_id='../evil')['ok'] is False
    finally:
        if app: app.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_json_api_rejects_unbounded_response(monkeypatch):
    class Response(io.BytesIO):
        status = 200
    monkeypatch.setattr('urllib.request.urlopen', lambda *a, **kw: Response(b'x' * (MAX_JSON_RESPONSE_BYTES + 1)))
    with pytest.raises(ApiError, match='слишком велик'):
        ServerApi('https://example.test').networks()


def test_server_url_validation_and_transactional_change():
    from cslvpn_client.service_runtime import validate_server_url
    assert validate_server_url('https://v.csl.by/base/') == 'https://v.csl.by/base'
    assert validate_server_url('http://127.0.0.1:8000') == 'http://127.0.0.1:8000'
    for bad in ('', 'http://public.example', 'file:///etc/passwd',
                'https://user:secret@example.com', 'https://example.com/?token=secret',
                'https://example.com/#secret', 'https://example.com?',
                'https://example.com/../secret', 'https://example.com\\evil',
                'https://example.com:99999', 'https://exa mple.com', 'https://example.com\n'):
        with pytest.raises(ValueError): validate_server_url(bad)
    backend = Backend()
    app = ServiceApplication(ServiceProfileStore(backend, lambda: ClientState(server='https://old.example')))
    assert app.set_server('https://new.example/') == 'https://new.example'
    assert app.get_server() == 'https://new.example'
    assert app._core.api.base_url == 'https://new.example'
    assert app._core.api.follow_redirects is False and app._core.api.include_error_detail is False
    assert ServiceProfileStore(backend, lambda: None).read().server == 'https://new.example'
    old = backend.value
    def fail(_raw): raise OSError('fake secret')
    backend.write = fail
    with pytest.raises(RuntimeError): app.set_server('https://third.example')
    assert backend.value == old and app.get_server() == 'https://new.example'
    assert app._core.api.base_url == 'https://new.example'
    app.close()


def test_registered_network_prevents_server_change_and_stale_jobs_invalidated(monkeypatch):
    from cslvpn_client.settings import NetworkProfile
    gate = threading.Event()
    backend = Backend()
    state = ClientState(server='https://old.example')
    app = ServiceApplication(ServiceProfileStore(backend, lambda: state))
    monkeypatch.setattr(app._jobs, '_discover', lambda _server: (gate.wait(2), {'networks': []})[1])
    job_id = app.start_discovery()
    assert app.set_server('https://new.example') == 'https://new.example'
    with pytest.raises(JobUnavailable): app.discovery_status(job_id)
    gate.set()
    app.close()
    state.networks['office'] = NetworkProfile(slug='office', member_id=1, agent_token='token')
    second = ServiceApplication(ServiceProfileStore(Backend(), lambda: state))
    with pytest.raises(RuntimeError): second.set_server('https://new.example')
    assert second.get_server() == 'https://old.example'
    second.close()


def test_service_server_rpc_hides_legacy_credentials():
    state = ClientState(server='https://user:fake-secret@example.test')
    app = ServiceApplication(ServiceProfileStore(Backend(), lambda: state))
    def request(method, **args):
        return json.loads(response_for(json.dumps({'version': 1, 'method': method, **args}).encode(),
                                       app.snapshot, application=app))
    result = request('get_server')
    assert result == {'ok': False, 'error': 'server setting unavailable'}
    assert 'fake-secret' not in str(result)
    assert request('set_server', server='https://safe.example')['server'] == 'https://safe.example'
    assert request('set_server', server='file:///etc/passwd') == {'ok': False, 'error': 'invalid request'}
    app.close()


def test_discovery_result_fits_bounded_ipc_frame():
    from cslvpn_client.service_protocol import MAX_MESSAGE
    from cslvpn_client.settings import PROTOCOLS
    items = [{'slug': 'a' * 32, 'name': '🛡' * 100, 'cidr': '2001:db8:ffff:ffff::/64',
              'protocols': [p[0] for p in PROTOCOLS], 'requires_password': True} for _ in range(8)]
    public = _public_networks(items)
    class Application:
        def discovery_status(self, _job_id):
            return {'state': 'complete', 'result': public}
    request = b'{"version":1,"method":"discovery_status","job_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
    result = response_for(request, application=Application())
    assert len(result) <= MAX_MESSAGE
    assert json.loads(result)['ok'] is True


def test_service_http_does_not_forward_redirect_or_server_error_details():
    redirected = []
    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            redirected.append(self.headers.get('Authorization'))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{}')
        def log_message(self, *_args): pass
    target = ThreadingHTTPServer(('127.0.0.1', 0), Target)
    target_thread = threading.Thread(target=target.serve_forever, daemon=True)
    target_thread.start()
    class Redirect(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header('Location', f'http://127.0.0.1:{target.server_port}/stolen')
            self.end_headers()
            self.wfile.write(b'{"detail":"fake-password-must-not-leak"}')
        def log_message(self, *_args): pass
    redirect = ThreadingHTTPServer(('127.0.0.1', 0), Redirect)
    redirect_thread = threading.Thread(target=redirect.serve_forever, daemon=True)
    redirect_thread.start()
    try:
        url = f'http://127.0.0.1:{redirect.server_port}'
        api = ServerApi(url, follow_redirects=False, include_error_detail=False)
        with pytest.raises(ApiError) as exc:
            api._request('GET', '/api/v1/me', token='fake-agent-token')
        assert exc.value.status == 302 and 'fake-password' not in str(exc.value)
        assert redirected == []
    finally:
        redirect.shutdown()
        redirect.server_close()
        target.shutdown()
        target.server_close()
        redirect_thread.join(timeout=2)
        target_thread.join(timeout=2)


def test_server_changes_cannot_bypass_discovery_worker_limit(monkeypatch):
    gate = threading.Event()
    started = threading.Condition()
    seen = []
    app = ServiceApplication(ServiceProfileStore(Backend(), lambda: ClientState(server='https://old.example')))
    def blocked(server):
        with started:
            seen.append(server)
            started.notify_all()
        assert gate.wait(5)
        return {'networks': []}
    monkeypatch.setattr(app._jobs, '_discover', blocked)
    try:
        first = app.start_discovery()
        with started:
            assert started.wait_for(lambda: len(seen) == 1, timeout=2)
        app.set_server('https://new.example')
        with pytest.raises(JobUnavailable): app.discovery_status(first)
        second = app.start_discovery()
        with started:
            assert started.wait_for(lambda: len(seen) == 2, timeout=2)
        app.set_server('https://third.example')
        with pytest.raises(JobUnavailable): app.discovery_status(second)
        # Invalidating IDs does not make hung workers disappear. Repeated URL
        # changes cannot create arbitrarily many blocked threads.
        for index in range(10):
            app.set_server(f'https://server{index}.example')
            with pytest.raises(JobUnavailable): app.start_discovery()
        assert seen == ['https://old.example', 'https://new.example']
        gate.set()
        deadline = time.monotonic() + 3
        while True:
            try:
                third = app.start_discovery()
                break
            except JobUnavailable:
                assert time.monotonic() < deadline
                time.sleep(.01)
        assert wait_job(app._jobs, third)['state'] == 'complete'
        assert seen[-1] == 'https://server9.example'
        with pytest.raises(JobUnavailable): app.discovery_status(first)
    finally:
        gate.set()
        app.close()


def test_invalidated_worker_cannot_overwrite_reused_id(monkeypatch):
    first_gate, second_gate = threading.Event(), threading.Event()
    first_started, second_started = threading.Event(), threading.Event()
    def discover(label):
        if label == 'old':
            first_started.set()
            assert first_gate.wait(3)
        else:
            second_started.set()
            assert second_gate.wait(3)
        return {'networks': [label]}
    monkeypatch.setattr('cslvpn_client.service_jobs.secrets.token_hex', lambda _: 'a' * 32)
    jobs = DiscoveryJobs(discover)
    try:
        old = jobs.start('old')
        assert first_started.wait(2)
        jobs.invalidate()
        new = jobs.start('new')
        assert new == old and second_started.wait(2)
        first_gate.set()
        deadline = time.monotonic() + 2
        while True:
            with jobs._lock:
                if jobs._active == 1:
                    break
            assert time.monotonic() < deadline
            time.sleep(.01)
        assert jobs.get(new) == {'state': 'running'}
        second_gate.set()
        assert wait_job(jobs, new)['result'] == {'networks': ['new']}
    finally:
        first_gate.set()
        second_gate.set()
        jobs.close()


def test_abnormal_worker_exit_releases_slot():
    def fail():
        raise SystemExit('not for clients')
    jobs = DiscoveryJobs(fail)
    try:
        assert wait_job(jobs, jobs.start()) == {'state': 'error'}
        assert wait_job(jobs, jobs.start()) == {'state': 'error'}
    finally:
        jobs.close()
