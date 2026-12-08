"""Best-effort CI instrumentation uses fake RAS, not actual Windows."""
import threading

import pytest

from cslvpn_client.service_ras_ci_trace import trace_session
from test_service_ras_dial import FakeRas, start


def test_trace_does_not_change_successful_dial_or_cleanup():
    api = FakeRas()
    session = start(api)
    events = []
    trace_session(session, lambda name, value: events.append((name, value)))
    session.wait_connected(threading.Event(), 1)
    session.close()
    assert session.closed() and api.hangs == 1
    assert ('Stage', 5) in events and ('HangResult', 0) in events
    assert ('StatusObserved', 1) in events and ('CloseResult', 1) in events
    assert all(type(v) is int and 0 <= v <= 0x7fffffff for _, v in events)
    assert 'secret' not in str(events) and '123' not in str(events)


def test_trace_does_not_suppress_cleanup_error_and_retains_handle():
    api = FakeRas()
    session = start(api)
    api.hang_error = 5
    events = []
    trace_session(session, lambda name, value: events.append((name, value)))
    with pytest.raises(OSError):
        session.close()
    assert not session.closed()
    assert ('HangResult', 5) in events and ('CloseResult', 2) in events
    api.hang_error = 0
    session.close()
    assert session.closed()


def test_trace_failure_does_not_affect_cleanup():
    session = start(FakeRas())
    def bad_write(*args):
        raise OSError('private diagnostic failure')
    trace_session(session, bad_write)
    session.wait_connected(threading.Event(), 1)
    session.close()
    assert session.closed()
