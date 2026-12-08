"""Experimental, platform-independent handshake observation primitives.

This module does not execute wg.exe, send packets or authenticate an OS tunnel
object. A caller must establish that its read is from the freshly created,
owned, single-peer adapter. Otherwise even a correctly parsed timestamp is not
sufficient evidence. Output/errors must never be logged because a broken or
hostile provider might return secrets instead of the requested narrow output.
"""
from __future__ import annotations

import math
import time

from .service_wireguard import _key

_MAX_OUTPUT = 1024
_MAX_TIMESTAMP = (1 << 64) - 1


def single_peer_handshake_timestamp(output, expected_peer):
    """Parse the exact peer's Unix-second timestamp; zero means no handshake.

    This parser does not prove which adapter supplied the data, timestamp
    freshness, clock validity, endpoint, route, or bidirectional traffic.
    """
    try:
        if type(output) is not bytes or len(output) > _MAX_OUTPUT:
            raise ValueError()
        if type(expected_peer) is not str:
            raise ValueError()
        _key(expected_peer)
        text = output.decode('ascii')
        lines = text.splitlines()
        if len(lines) != 1:
            raise ValueError()
        fields = lines[0].split('\t')
        if len(fields) != 2 or fields[0] != expected_peer:
            raise ValueError()
        seconds = fields[1]
        if not seconds or len(seconds) > 20 or not seconds.isascii() or not seconds.isdecimal():
            raise ValueError()
        timestamp = int(seconds)
        if timestamp > _MAX_TIMESTAMP:
            raise ValueError()
        return timestamp
    except (UnicodeError, TypeError, ValueError):
        raise ValueError('invalid handshake observation') from None


def single_peer_handshake(output, expected_peer):
    """Nonzero handshake only; safe for an independently verified fresh adapter."""
    return single_peer_handshake_timestamp(output, expected_peer) != 0


def handshake_advanced(before, after):
    """Report positive timestamp advancement, or unknown for every other case.

    Both readings must be independently tied to the *same* authenticated
    adapter instance and peer, with a reliable clock and no time adjustment.
    WireGuard can reuse a valid session without a new handshake, so unchanged
    timestamps never demonstrate a failed connection or justify recovery.
    """
    if (type(before) is not int or type(after) is not int or before < 0
            or after < 0 or before > _MAX_TIMESTAMP or after > _MAX_TIMESTAMP):
        return 'unknown'
    return 'advanced' if after > before else 'unknown'


def observe_attempt(cancel, *, send_probe, read_handshake, timeout=20.0,
                    interval=0.5, clock=time.monotonic):
    """Probe an owned fresh tunnel; return verified, timeout, or unknown.

    Injected send/read must themselves be bounded, cancellation-aware, and tied
    to the exact owned adapter and expected peer. A send result must be True if
    a probe was actually sent; read results must be True/False or None for an
    unavailable observation. A timeout is returned only after a successful
    negative read at/after the deadline. Exceptions and cancellation are unknown.
    A handshake validates the peer, not the routes or bidirectional data path.
    """
    if (type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 120
            or type(interval) not in (int, float) or not math.isfinite(interval) or not 0 < interval <= 10
            or not callable(send_probe) or not callable(read_handshake) or not callable(clock)):
        raise ValueError('invalid handshake probe configuration')
    try:
        if cancel.is_set(): return 'unknown'
        if send_probe() is not True or cancel.is_set(): return 'unknown'
        start = clock()
        if type(start) not in (int, float) or not math.isfinite(start): return 'unknown'
        last = start
        deadline = start + timeout
        if not math.isfinite(deadline) or deadline <= start: return 'unknown'
        while not cancel.is_set():
            result = read_handshake()
            if cancel.is_set(): return 'unknown'
            now = clock()
            if type(now) not in (int, float) or not math.isfinite(now) or now < last:
                return 'unknown'
            last = now
            if result is True: return 'verified'
            if result is not False: return 'unknown'
            if now >= deadline: return 'timeout'
            if cancel.wait(min(interval, deadline - now)): return 'unknown'
    except Exception:
        # The provider can fail with sensitive output in an exception. Do not
        # forward or log it, and do not confuse failed observation with timeout.
        return 'unknown'
    return 'unknown'
