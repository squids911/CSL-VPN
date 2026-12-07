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


def single_peer_handshake(output, expected_peer):
    """Parse exactly one `wg show <owned-name> latest-handshakes` result.

    Return False for timestamp zero, True for nonzero. A nonzero timestamp is
    evidence of this attempt only when the caller has proven the adapter was
    freshly created and the reader actually queried that adapter. No wall-clock
    comparison is performed; Unix timestamps can be affected by clock changes.
    Malformed, extra, missing or unexpected peers are observation failures.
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
        return timestamp != 0
    except (UnicodeError, TypeError, ValueError):
        raise ValueError('invalid handshake observation') from None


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
