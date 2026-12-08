"""Experimental selection policy for authenticated WireGuard endpoint trials.

Pure decision logic only: not wired to SCM, a platform probe or the GUI.
A trial MUST use a new owned tunnel with the appropriate routes. The caller
must actively trigger a handshake and may report ``verified`` only for a fresh,
authenticated handshake belonging to that trial. A running adapter, an HTTP
heartbeat, ICMP to the endpoint, or a stale handshake are not proof.

Unknown observation never switches a working tunnel. State and trial numbers
are process-local; the lifecycle owner must serialize callbacks, ignore late
results and fully remove the previous tunnel before starting the next one.
"""
from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class Trial:
    generation: int
    endpoint: str  # 'public' or 'office', not an actual address


class AutoEndpointPolicy:
    """Try public, then office; after both fail, retry after a bounded delay."""

    def __init__(self, *, trial_seconds=20.0, retry_seconds=30.0):
        self.trial_seconds = self._duration(trial_seconds)
        self.retry_seconds = self._duration(retry_seconds)
        self.generation = 0
        self.phase = 'idle'
        self.trial = None
        self.probe_sent = False
        self.deadline = None
        self._last_time = None

    @staticmethod
    def _duration(value):
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise ValueError('invalid duration')
        return float(value)

    def _time(self, now):
        if (type(now) not in (int, float) or not math.isfinite(now)
                or (self._last_time is not None and now < self._last_time)):
            raise ValueError('invalid monotonic time')
        self._last_time = now
        return float(now)

    def _start(self, endpoint, now):
        self.generation += 1
        self.trial = Trial(self.generation, endpoint)
        self.phase = 'probing'
        self.probe_sent = False
        self.deadline = None  # timeout starts only when a real probe was sent
        return self.trial

    def start(self, now):
        now = self._time(now)
        if self.phase != 'idle':
            raise RuntimeError('policy already started')
        return self._start('public', now)

    def network_changed(self, now):
        """Invalidate old callbacks; caller must clean up before the new trial."""
        now = self._time(now)
        if self.phase in ('idle', 'stopped'):
            raise RuntimeError('policy not running')
        return self._start('public', now)

    def observe(self, trial, now, observation):
        """Return a new trial only if a new attempt is due, otherwise None.

        ``sent`` means a real handshake-inducing probe was successfully sent;
        ``verified`` means the expected peer completed a fresh handshake for
        this trial. ``unknown`` is an observation failure and is never treated
        as proof that a path is down. ``no_handshake`` means the trusted reader
        successfully checked that this trial has no fresh handshake.
        """
        now = self._time(now)
        if observation not in ('sent', 'verified', 'unknown', 'no_handshake'):
            raise ValueError('invalid observation')
        if self.phase != 'probing' or trial != self.trial:
            return None
        if observation == 'verified':
            self.phase = 'connected'
            self.deadline = None
            return None
        if observation == 'sent' and not self.probe_sent:
            self.probe_sent = True
            self.deadline = now + self.trial_seconds
        if observation == 'no_handshake' and self.probe_sent and now >= self.deadline:
            if self.trial.endpoint == 'public':
                return self._start('office', now)
            self.phase = 'waiting'
            self.deadline = now + self.retry_seconds
        return None

    def retry(self, now):
        now = self._time(now)
        if self.phase == 'waiting' and now >= self.deadline:
            return self._start('public', now)
        return None

    def stop(self, now):
        self._time(now)
        self.generation += 1
        self.phase = 'stopped'
        self.trial = None
        self.deadline = None
        self.probe_sent = False
