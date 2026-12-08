"""HOME control host lifecycle using fake SCM/pipe, no OS resources."""
import threading

import pytest

from cslvpn_client.service_home_ras_control_host import run_control_service
from cslvpn_client.service_home_ras_control import HomeRasController

TEST_ID = '0123456789abcdef0123456789abcdef'


def test_separate_control_host_uses_one_identity_and_stops_when_empty():
    events = []
    def fake_pipe(stop, **kwargs):
        events.append('pipe')
        assert kwargs['_home_ras_test_id'] == TEST_ID
        controller = kwargs['_home_ras_handler']
        assert type(controller) is HomeRasController and controller._id == TEST_ID
        kwargs['ready']()
    def fake_dispatch(worker, **kwargs):
        assert kwargs == {'_home_ras_test_id': TEST_ID}
        worker(threading.Event(), lambda: events.append('ready'))
        return 0
    def fail_wait(_seconds): pytest.fail('unused controller should stop immediately')
    assert run_control_service(TEST_ID, _dispatch=fake_dispatch, _run_pipe=fake_pipe, _wait=fail_wait) == 0
    assert events == ['pipe', 'ready']


def test_host_retains_owner_until_cleanup_confirmed():
    events = []
    class Controller:
        def __init__(self, identity): self.ready = False; assert identity == TEST_ID
        def stop(self): events.append('stop')
        def shutdown_safe(self): events.append('check'); return self.ready
    def wait(_seconds):
        events.append('wait')
        controller.ready = True
    controller = Controller(TEST_ID)
    def dispatch(worker, **_kwargs): worker(threading.Event(), lambda: None); return 0
    def run_pipe(*_args, **_kwargs): return None
    assert run_control_service(TEST_ID, _dispatch=dispatch, _run_pipe=run_pipe,
        _controller_factory=lambda _id: controller, _wait=wait) == 0
    assert events == ['stop', 'check', 'wait', 'stop', 'check']


def test_invalid_identity_cannot_start_any_host_or_create_controller():
    def forbidden(*_args, **_kw): pytest.fail('must reject before creating controller')
    for bad in (None, '', 'A' * 32, '../unsafe'):
        with pytest.raises(ValueError):
            run_control_service(bad, _controller_factory=forbidden, _dispatch=forbidden)
