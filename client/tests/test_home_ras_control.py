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
