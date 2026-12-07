"""Experimental debounce of *verified* physical-network snapshots.

No Windows snapshot provider exists here and this module is not connected to
service startup or tunnel control. A provider must exclude the owned VPN adapter,
avoid raw secret identifiers in logs, and return None when observation is not
reliable. Merely obtaining a snapshot does not prove endpoint reachability.
"""
from __future__ import annotations

import math


class StableNetworkChanges:
    """Report stable changes once, without treating unknown as disconnection."""
    def __init__(self, *, stable_seconds=5.0, min_interval=30.0):
        for value in (stable_seconds, min_interval):
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 300:
                raise ValueError('invalid network timing')
        self.stable_seconds = float(stable_seconds)
        self.min_interval = float(min_interval)
        self.baseline = None
        self.candidate = None
        self.candidate_since = None
        self.last_emitted = None
        self.last_time = None

    def observe(self, now, fingerprint):
        if (type(now) not in (int, float) or not math.isfinite(now)
                or (self.last_time is not None and now < self.last_time)):
            raise ValueError('invalid monotonic time')
        if fingerprint is not None and (type(fingerprint) is not bytes or not 1 <= len(fingerprint) <= 64):
            raise ValueError('invalid network fingerprint')
        self.last_time = now
        if fingerprint is None:
            self.candidate = self.candidate_since = None
            return False
        if self.baseline is None:
            self.baseline = fingerprint
            return False
        if fingerprint == self.baseline:
            self.candidate = self.candidate_since = None
            return False
        if fingerprint != self.candidate:
            self.candidate, self.candidate_since = fingerprint, now
            return False
        if now - self.candidate_since < self.stable_seconds:
            return False
        if self.last_emitted is not None and now - self.last_emitted < self.min_interval:
            return False
        self.baseline = fingerprint
        self.candidate = self.candidate_since = None
        self.last_emitted = now
        return True
