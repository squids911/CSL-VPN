"""HOME runner: pure simulated checks only, no OS/network/profile operations.

This deliberately exercises production decision code with an injected fake RAS
API. It is not evidence of a real Windows RAS call, handshake, or VPN traffic.
"""
from __future__ import annotations

import ctypes as c
import json
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client import service_ras_dial as ras
from cslvpn_client import service_pipe
from cslvpn_client.service_home_ras_plan import make_plan, require_actual_test_enabled, unresolved_blockers
from cslvpn_client.service_home_ras_host import run_status_service
from cslvpn_client.service_home_ras_attempt import HomeRasAttempt
from cslvpn_client.service_home_ras_journal import HomeRasJournal
from cslvpn_client.service_home_ras_file import _FileJournalBackend
from cslvpn_client.service_home_ras_control import HomeRasController
from cslvpn_client.service_tunnels import TemporaryTunnelError
from cslvpn_client.service_wireguard_auto import AutoEndpointPolicy
from cslvpn_client.service_wireguard_probe import handshake_advanced


class FakeRas:
    def __init__(self):
        self.invalid = False
        self.hangs = 0

    def RasDialW(self, extension, book, params, kind, notifier, out):
        assert kind == 2 and bool(notifier)
        c.cast(out, c.POINTER(ras.w.HANDLE)).contents.value = 123
        return 0

    def RasGetConnectStatusW(self, handle, out):
        if self.invalid:
            return ras._INVALID_HANDLE
        value = c.cast(out, c.POINTER(ras._Status)).contents
        value.state, value.error = ras._CONNECTED, 0
        return 0

    def RasHangUpW(self, handle):
        self.hangs += 1
        self.invalid = True
        return 0


def main():
    api = FakeRas()
    session = ras.RasDialSession(api).start('CI-only.pbk', 'cslv-' + 'a' * 20, 'fake', 'fake')
    session.wait_connected(threading.Event(), timeout=1)
    session.close(timeout=1)
    assert session.closed() and api.hangs == 1

    # An initially invalid status remains ambiguous after a successful hang-up.
    api = FakeRas()
    session = ras.RasDialSession(api).start('CI-only.pbk', 'cslv-' + 'b' * 20, 'fake', 'fake')
    api.invalid = True
    try:
        session.close(timeout=.01)
    except TemporaryTunnelError:
        pass
    else:
        raise AssertionError('unobserved RAS handle was incorrectly released')
    assert not session.closed() and api.hangs == 1
    api.invalid = False
    assert session._status() is not None
    api.invalid = True
    session.close(timeout=1)
    assert session.closed() and api.hangs == 1

    # If the call raises across the boundary, a NULL output does not prove the
    # dial never started. This is a fake exception, not a Windows RAS call.
    class InterruptedRas(FakeRas):
        def RasDialW(self, *_args): raise OSError('synthetic interruption')
    session = ras.RasDialSession(InterruptedRas())
    try:
        session.start('CI-only.pbk', 'cslv-' + 'c' * 20, 'fake', 'fake')
    except OSError:
        pass
    else:
        raise AssertionError('interrupted native call accepted')
    assert not session.closed()
    try:
        session.close(timeout=.01)
    except TemporaryTunnelError:
        pass
    else:
        raise AssertionError('uncertain native call was incorrectly released')

    policy = AutoEndpointPolicy(trial_seconds=2)
    public = policy.start(0)
    assert policy.observe(public, 1, 'sent') is None
    assert policy.observe(public, 3, 'unknown') is None
    office = policy.observe(public, 4, 'no_handshake')
    assert office.endpoint == 'office'
    assert policy.observe(public, 5, 'verified') is None
    policy.observe(office, 6, 'verified')
    assert policy.phase == 'connected'
    assert handshake_advanced(12, 12) == 'unknown'
    assert handshake_advanced(12, 13) == 'advanced'

    plan = make_plan('0123456789abcdef0123456789abcdef')
    assert plan.service_name != 'CslVpnClient' and plan.ras_entry == 'cslv-0123456789abcdef0123'
    assert service_pipe._pipe_identity() == (service_pipe.PIPE_NAME, 'CslVpnClient')
    assert service_pipe._pipe_identity(plan.test_id) == (plan.pipe_name, plan.service_name)
    seen = []
    def fake_dispatch(worker, **kwargs):
        assert kwargs == {'_home_ras_test_id': plan.test_id}
        worker(threading.Event(), lambda: seen.append('ready'))
        return 0
    def fake_pipe(_stop, **kwargs):
        assert set(kwargs) == {'ready', '_home_ras_test_id'}
        assert kwargs['_home_ras_test_id'] == plan.test_id
        kwargs['ready']()
    assert run_status_service(plan.test_id, _dispatch=fake_dispatch, _run_pipe=fake_pipe) == 0
    assert seen == ['ready']
    class FakeOwnedDriver:
        def __init__(self): self.handle, self.fail_close = object(), True
        def connect(self, slug, cancel): return self.handle
        def disconnect(self, slug, handle):
            assert slug == 'home-ras-test' and handle is self.handle
            if self.fail_close: raise OSError('simulated uncertain close')
    owned = FakeOwnedDriver()
    attempt = HomeRasAttempt(owned)
    assert attempt.connect()['state'] == 'connected'
    assert attempt.probe(lambda: 'success')['traffic'] == 'success'
    assert attempt.close()['state'] == 'cleanup-required'
    owned.fail_close = False
    assert attempt.close()['state'] == 'finished'
    class FakeJournalFile:
        def __init__(self): self.raw, self.flushed, self.closed = None, 0, False
        def read(self): return self.raw
        def write_durable(self, raw): self.raw, self.flushed = raw, self.flushed + 1
        def close(self): self.closed = True
    journal_file = FakeJournalFile()
    class FakeExclusivePlatform:
        def create_only(self, test_id):
            assert test_id == plan.test_id
            return journal_file
    holder = HomeRasJournal(plan.test_id, FakeExclusivePlatform())
    name = holder.journal.reserve('home-ras-test', available=lambda _: True)
    holder.journal.begin_create('home-ras-test', name)
    assert journal_file.flushed == 2 and holder.journal.entries()['home-ras-test']['phase'] == 'creating'
    try:
        holder.close()
    except RuntimeError:
        pass
    else:
        raise AssertionError('unresolved HOME journal was closed')
    assert not journal_file.closed and journal_file.raw
    class FailedCloseKernel:
        def __init__(self): self.calls = 0
        def CloseHandle(self, _handle):
            self.calls += 1
            raise OSError('synthetic unknown close')
    failed_kernel = FailedCloseKernel()
    failed_backend = _FileJournalBackend(failed_kernel, 123)
    class FailedClosePlatform:
        def create_only(self, _test_id): return failed_backend
    # Use a minimal synthetic empty read; never touch an actual handle.
    failed_backend.read = lambda: None
    failed_holder = HomeRasJournal(plan.test_id, FailedClosePlatform())
    for _ in range(2):
        try:
            failed_holder.close()
        except (OSError, RuntimeError):
            pass
        else:
            raise AssertionError('uncertain close was reported successful')
    assert failed_kernel.calls == 1
    controller = HomeRasController(plan.test_id)
    assert json.loads(controller.handle(b'{"version":1,"method":"stop"}'))['accepted'] is True
    fake_request = json.dumps({'version': 1, 'method': 'start', 'server': 'vpn.example',
        'username': 'fake@hub', 'password': 'fake-password', 'psk': 'fake-psk',
        'network_cidr': '10.23.45.0/24', 'vpn_ip': '10.23.45.2'}).encode()
    reply = controller.handle(fake_request)
    assert json.loads(reply)['error'] == 'already_started_or_stopped'
    assert b'fake-password' not in reply and b'fake-psk' not in reply
    assert controller.shutdown_safe()
    try:
        service_pipe._query('set_server', _home_ras_test_id=plan.test_id)
    except ValueError:
        pass
    else:
        raise AssertionError('mutating request allowed on HOME test pipe')
    assert 'isolated-phonebook-identity-and-cross-process-lock' in unresolved_blockers()
    try:
        require_actual_test_enabled()
    except RuntimeError:
        pass
    else:
        raise AssertionError('unreviewed HOME RAS execution was allowed')
    print('HOME pure simulated RAS ownership, test plan and WireGuard policy: OK; no real VPN tested')


if __name__ == '__main__':
    main()
