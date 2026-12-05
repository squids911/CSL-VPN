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
