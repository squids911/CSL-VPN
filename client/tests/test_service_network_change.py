import math

import pytest

from cslvpn_client.service_network_change import StableNetworkChanges


def test_initial_snapshot_is_not_a_change_and_stable_transition_fires_once():
    tracker = StableNetworkChanges(stable_seconds=5, min_interval=30)
    assert not tracker.observe(0, None)
    assert not tracker.observe(1, b'office')
    assert not tracker.observe(2, b'office')
    assert not tracker.observe(3, b'home')
    assert not tracker.observe(7.9, b'home')
    assert tracker.observe(8, b'home')
    assert not tracker.observe(9, b'home')


def test_unknown_and_flaps_do_not_change_the_baseline():
    tracker = StableNetworkChanges(stable_seconds=5)
    tracker.observe(0, b'office')
    tracker.observe(1, b'home')
    tracker.observe(5, None)
    assert not tracker.observe(10, b'home')
    assert not tracker.observe(12, b'office')
    assert not tracker.observe(13, b'home')
    assert not tracker.observe(17, b'home')
    assert tracker.observe(18, b'home')


def test_minimum_interval_throttles_but_does_not_forget_new_network():
    tracker = StableNetworkChanges(stable_seconds=2, min_interval=10)
    tracker.observe(0, b'a')
    tracker.observe(1, b'b')
    assert tracker.observe(3, b'b')
    assert not tracker.observe(4, b'c')
    assert not tracker.observe(6, b'c')
    assert not tracker.observe(12.99, b'c')
    assert tracker.observe(13, b'c')


def test_invalid_input_does_not_advance_time_or_expose_identifiers():
    tracker = StableNetworkChanges()
    tracker.observe(10, b'office')
    for fingerprint in (b'', b'x' * 65, 'secret', 3):
        with pytest.raises(ValueError) as exc:
            tracker.observe(11, fingerprint)
        assert 'secret' not in str(exc.value)
    assert tracker.last_time == 10
    for timestamp in (9, math.nan, math.inf, True):
        with pytest.raises(ValueError): tracker.observe(timestamp, b'home')
    for value in (0, -1, 301, True, math.nan):
        with pytest.raises(ValueError): StableNetworkChanges(stable_seconds=value)
