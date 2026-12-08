"""Status-only host orchestration; fake SCM and transport, no OS resources."""
import threading

import pytest

from cslvpn_client.service_home_ras_host import run_status_service

TEST_ID = '0123456789abcdef0123456789abcdef'


def test_identical_id_and_status_only_worker():
    calls = []
    stop = threading.Event()
    def fake_pipe(event, **kwargs):
        assert event is stop
        assert set(kwargs) == {'ready', '_home_ras_test_id'}
        assert kwargs['_home_ras_test_id'] == TEST_ID
        calls.append('pipe')
        kwargs['ready']()
    def fake_dispatch(worker, **kwargs):
        assert kwargs == {'_home_ras_test_id': TEST_ID}
        calls.append('dispatch')
        worker(stop, lambda: calls.append('ready'))
        return 0
    assert run_status_service(TEST_ID, _dispatch=fake_dispatch, _run_pipe=fake_pipe) == 0
    assert calls == ['dispatch', 'pipe', 'ready']


def test_bad_or_missing_id_rejected_before_dispatch():
    def fail(*_args, **_kwargs): pytest.fail('must not run SCM or create pipe')
    for value in (None, '', '../bad', '0' * 31, 'A' * 32):
        with pytest.raises(ValueError):
            run_status_service(value, _dispatch=fail, _run_pipe=fail)


def test_pipe_failure_is_not_marked_ready():
    calls = []
    def fake_dispatch(worker, **_kwargs):
        worker(threading.Event(), lambda: calls.append('ready'))
    def failed_pipe(*_args, **_kwargs): raise OSError('fake failure')
    with pytest.raises(OSError):
        run_status_service(TEST_ID, _dispatch=fake_dispatch, _run_pipe=failed_pipe)
    assert calls == []
