"""Controller behavior with fake driver and no real transport or network."""
import json
import threading
import time

from cslvpn_client.service_home_ras_control import HomeRasController
from test_home_ras_protocol import request

TEST_ID = '0123456789abcdef0123456789abcdef'
STATUS = b'{"version":1,"method":"status"}'
STOP = b'{"version":1,"method":"stop"}'


def response(controller, raw):
    return json.loads(controller.handle(raw))


def until(predicate):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if predicate(): return
        threading.Event().wait(.005)
    raise AssertionError('controller did not reach test state')


class FakeTest:
    def __init__(self):
        self.state = 'new'
        self.outcome = 'not-run'
        self.cancelled = False
        self.disconnects = 0
        self.released = False
        self.fail_once = False
    def snapshot(self): return {'state': self.state, 'outcome': self.outcome, 'traffic': 'not-run'}
    def connect(self): self.state = 'connected'; self.outcome = 'connected'
    def cancel(self): self.cancelled = True
    def disconnect(self):
        self.disconnects += 1
        self.state = 'cleanup-required' if self.fail_once and self.disconnects == 1 else 'finished'
        return self.snapshot()
    def release(self): self.released = True
    def retain_dial_thread(self): pass  # fake has no native dial operation


def test_start_is_one_shot_stop_retries_only_explicitly_and_never_leaks_secrets():
    fake = FakeTest(); fake.fail_once = True
    def factory(test_id, profile):
        assert test_id == TEST_ID and profile.protocol == 'softether-l2tp'
        assert 'fake-password' in profile.configs['softether-l2tp']['config']
        return fake
    controller = HomeRasController(TEST_ID, _factory=factory)
    assert response(controller, STATUS)['state'] == 'new'
    assert response(controller, request())['accepted'] is True
    until(lambda: controller.snapshot()['state'] == 'connected')
    assert response(controller, request())['error'] == 'already_started_or_stopped'
    assert response(controller, STOP)['accepted'] is True
    until(lambda: controller.snapshot()['state'] == 'cleanup-required' and not controller._cleaning)
    assert fake.cancelled and not fake.released and fake.disconnects == 1
    assert response(controller, STOP)['accepted'] is True
    until(lambda: fake.released and controller.snapshot()['state'] == 'finished')
    assert fake.disconnects == 2 and controller._test is None
    until(controller.shutdown_safe)
    for raw in (STATUS, STOP, b'{"version":1,"method":"status","secret":"fake-password"}'):
        reply = controller.handle(raw)
        assert b'fake-password' not in reply and b'fake-psk' not in reply


def test_stop_during_connection_is_nonblocking_and_late_handle_is_cleaned():
    entered, release = threading.Event(), threading.Event()
    fake = FakeTest()
    def connect():
        fake.state = 'connecting'; entered.set()
        assert release.wait(2)
        fake.state = 'connected'; fake.outcome = 'connected'
    fake.connect = connect
    controller = HomeRasController(TEST_ID, _factory=lambda *_: fake)
    assert response(controller, request())['accepted']
    assert entered.wait(2)
    assert response(controller, STOP)['accepted'] and fake.cancelled
    assert not fake.released
    release.set()
    until(lambda: fake.released and controller.snapshot()['state'] == 'finished')
    assert fake.disconnects == 1


def test_default_factory_blocks_without_touching_real_windows():
    controller = HomeRasController(TEST_ID)
    assert response(controller, request())['accepted']
    until(lambda: controller.snapshot()['state'] == 'blocked')
    assert response(controller, STATUS)['outcome'] == 'unknown'
    assert response(controller, STOP)['accepted']
    assert controller.snapshot()['state'] == 'blocked' and not controller.shutdown_safe()


def test_unexpected_exception_never_fabricates_cleanup_or_exposes_details():
    fake = FakeTest()
    def failed_connect():
        fake.state = 'connected'
        raise RuntimeError('fake-password sensitive exception')
    fake.connect = failed_connect
    controller = HomeRasController(TEST_ID, _factory=lambda *_: fake)
    assert response(controller, request())['accepted']
    until(lambda: controller.snapshot()['state'] == 'blocked')
    assert b'fake-password' not in controller.handle(STATUS)
    assert response(controller, STOP)['accepted']
    assert not fake.released and fake.disconnects == 0 and controller._test is fake


def test_untrusted_snapshot_fields_are_sanitized_and_stop_before_start_blocks_start():
    controller = HomeRasController(TEST_ID)
    assert response(controller, STOP)['accepted']
    assert response(controller, request())['error'] == 'already_started_or_stopped'
    fake = FakeTest()
    fake.snapshot = lambda: {'state': 'fake-password', 'outcome': 'connected', 'traffic': 'not-run', 'secret': 'fake-psk'}
    controller = HomeRasController(TEST_ID, _factory=lambda *_: fake)
    assert response(controller, request())['accepted']
    until(lambda: controller.snapshot()['state'] == 'blocked')
    assert b'fake-password' not in controller.handle(STATUS)
    assert b'fake-psk' not in controller.handle(STATUS)


def test_connect_thread_construction_failure_is_blocked(monkeypatch):
    from cslvpn_client import service_home_ras_control as control
    def fail(**_kwargs):
        raise RuntimeError('thread constructor failed')
    controller = HomeRasController(TEST_ID)
    monkeypatch.setattr(control.threading, 'Thread', fail)
    assert response(controller, request())['error'] == 'operation_unavailable'
    assert controller.snapshot()['state'] == 'blocked'
    assert not controller._starting
    response(controller, STOP)
    assert not controller.shutdown_safe()


def test_cleanup_thread_construction_failure_can_retry(monkeypatch):
    from cslvpn_client import service_home_ras_control as control
    fake = FakeTest()
    controller = HomeRasController(TEST_ID, _factory=lambda *_: fake)
    assert response(controller, request())['accepted']
    until(lambda: controller.snapshot()['state'] == 'connected' and not controller._starting)
    original = control.threading.Thread
    def fail(**_kwargs): raise RuntimeError('thread constructor failed')
    monkeypatch.setattr(control.threading, 'Thread', fail)
    assert response(controller, STOP)['error'] == 'operation_unavailable'
    assert controller._test is fake and not controller._cleaning
    assert not controller.shutdown_safe()
    monkeypatch.setattr(control.threading, 'Thread', original)
    assert response(controller, STOP)['accepted']
    until(controller.shutdown_safe)
    assert fake.released and fake.disconnects == 1


def test_cleanup_thread_start_uncertainty_cannot_spawn_second_worker(monkeypatch):
    from cslvpn_client import service_home_ras_control as control
    fake = FakeTest()
    controller = HomeRasController(TEST_ID, _factory=lambda *_: fake)
    assert response(controller, request())['accepted']
    until(lambda: controller.snapshot()['state'] == 'connected' and not controller._starting)
    calls = []
    class UncertainThread:
        def __init__(self, **kwargs): calls.append(kwargs['name'])
        def start(self): raise RuntimeError('thread start outcome unknown')
    monkeypatch.setattr(control.threading, 'Thread', UncertainThread)
    assert response(controller, STOP)['error'] == 'operation_unavailable'
    assert controller.snapshot()['state'] == 'blocked'
    assert response(controller, STOP)['accepted']
    assert calls == ['home-ras-cleanup'] and controller._test is fake
    assert not controller.shutdown_safe() and not fake.released


def test_dial_thread_stays_alive_through_unconfirmed_cleanup_until_release():
    from cslvpn_client.service_home_ras_test import HomeRasTest
    from test_home_ras_test import JournalPlatform
    from test_service_owned_l2tp import Platform, GUID

    platform, disk = Platform(), JournalPlatform()
    platform.fail_dial = platform.fail_stop = True
    dial_thread = []
    def create(name, _config): platform.entries[name] = GUID
    def start(_session, name, _config):
        dial_thread.append(threading.current_thread())
        platform.calls.add(name)
    platform.create = create
    platform.start = start
    controller = HomeRasController(TEST_ID, _factory=lambda identity, profile:
        HomeRasTest(identity, profile, platform=platform, journal_platform=disk))
    try:
        assert response(controller, request())['accepted']
        until(lambda: controller.snapshot()['state'] == 'cleanup-required' and not controller._starting)
        assert len(dial_thread) == 1 and dial_thread[0].is_alive()
        assert response(controller, STOP)['accepted']
        until(lambda: not controller._cleaning and controller.snapshot()['state'] == 'cleanup-required')
        assert dial_thread[0].is_alive() and not controller.shutdown_safe()
    finally:
        platform.fail_stop = False
        controller.stop()
        until(controller.shutdown_safe)
        dial_thread[0].join(2)
    assert not dial_thread[0].is_alive() and disk.backend.closed and not platform.entries
