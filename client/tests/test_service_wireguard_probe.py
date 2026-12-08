import threading

import pytest

from cslvpn_client.service_wireguard_probe import observe_attempt, single_peer_handshake
from test_service_wireguard import PRIVATE, PUBLIC


def test_single_peer_timestamp_zero_or_nonzero():
    assert single_peer_handshake(f'{PUBLIC}\t0\n'.encode(), PUBLIC) is False
    assert single_peer_handshake(f'{PUBLIC}\t1796670427\r\n'.encode(), PUBLIC) is True


@pytest.mark.parametrize('data', [
    b'', b'private-key=secret\n', b'x' * 1025, b'\xff',
    f'{PUBLIC}\t-1\n'.encode(), f'{PUBLIC}\t1 2\n'.encode(),
    f'{PUBLIC}\t18446744073709551616\n'.encode(),
    f'{PUBLIC}\t1\n{PUBLIC}\t0\n'.encode(),
    f'{PRIVATE}\t1\n'.encode(), f'{PUBLIC} 1\n'.encode(),
])
def test_invalid_or_wrong_peer_is_unknown_and_does_not_leak(data):
    with pytest.raises(ValueError) as exc:
        single_peer_handshake(data, PUBLIC)
    assert str(exc.value) == 'invalid handshake observation'
    assert PRIVATE not in str(exc.value) and 'secret' not in str(exc.value)


class FakeTime:
    def __init__(self): self.now = 0.0; self.cancelled = False
    def clock(self): return self.now
    def is_set(self): return self.cancelled
    def wait(self, seconds):
        self.now += seconds
        return self.cancelled


def test_verified_handshake_and_negative_timeout():
    clock = FakeTime()
    reads = iter([False, False, True])
    assert observe_attempt(clock, send_probe=lambda: True, read_handshake=lambda: next(reads),
                           timeout=2, interval=.5, clock=clock.clock) == 'verified'
    assert clock.now == 1
    clock = FakeTime()
    count = []
    def read():
        count.append(clock.now)
        return False
    assert observe_attempt(clock, send_probe=lambda: True, read_handshake=read,
                           timeout=2, interval=.5, clock=clock.clock) == 'timeout'
    assert count[-1] == 2


def test_unknown_observation_and_failed_send_never_mean_timeout():
    clock = FakeTime()
    assert observe_attempt(clock, send_probe=lambda: False, read_handshake=lambda: False,
                           timeout=1, interval=.5, clock=clock.clock) == 'unknown'
    def bad(): raise RuntimeError('private-key-should-not-leak')
    assert observe_attempt(clock, send_probe=lambda: True, read_handshake=bad,
                           timeout=1, interval=.5, clock=clock.clock) == 'unknown'
    assert observe_attempt(clock, send_probe=lambda: True, read_handshake=lambda: None,
                           timeout=1, interval=.5, clock=clock.clock) == 'unknown'
    assert observe_attempt(clock, send_probe=lambda: True, read_handshake=lambda: 0,
                           timeout=1, interval=.5, clock=clock.clock) == 'unknown'


def test_cancellation_before_and_during_read_is_unknown():
    cancel = threading.Event()
    cancel.set()
    assert observe_attempt(cancel, send_probe=lambda: pytest.fail('must not send'),
                           read_handshake=lambda: False) == 'unknown'
    cancel.clear()
    def read(): cancel.set(); return True
    assert observe_attempt(cancel, send_probe=lambda: True, read_handshake=read) == 'unknown'


def test_invalid_timing_rejected_and_backward_clock_is_unknown():
    clock = FakeTime()
    with pytest.raises(ValueError):
        observe_attempt(clock, send_probe=lambda: True, read_handshake=lambda: False, timeout=121)
    times = iter([5.0, 4.0])
    assert observe_attempt(clock, send_probe=lambda: True, read_handshake=lambda: False,
                           clock=lambda: next(times)) == 'unknown'


def test_timestamp_advance_is_positive_evidence_only_with_independent_identity():
    from cslvpn_client.service_wireguard_probe import single_peer_handshake_timestamp, handshake_advanced
    first = single_peer_handshake_timestamp(f'{PUBLIC}\t123\n'.encode(), PUBLIC)
    second = single_peer_handshake_timestamp(f'{PUBLIC}\t124\n'.encode(), PUBLIC)
    assert handshake_advanced(first, second) == 'advanced'
    for before, after in [(123, 123), (123, 0), (123, 122), (True, 1),
                          (-1, 1), (None, 1), (0, 1 << 64)]:
        assert handshake_advanced(before, after) == 'unknown'
