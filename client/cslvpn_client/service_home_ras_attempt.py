"""One-shot HOME RAS lifecycle coordinator; no OS adapter or entry point.

The injected owned driver is responsible for journal-before-side-effect,
profile identity, RAS lifetime and verified cleanup. This coordinator must be
kept alive while state is blocked: cancellation, a timeout, or an exception is
not proof that Windows has finished a native operation. No automatic retries,
process termination, journal deletion, credentials or addresses are provided.
"""
from __future__ import annotations

import threading

from .service_tunnels import AuthorizationRejected, TemporaryTunnelError, PermanentTunnelError, TunnelCleanupRequired


class HomeRasAttempt:
    """One connection attempt. Public state contains only fixed, non-secret labels.

    Construct with a dedicated driver/journal/profile; sharing a driver with the
    installed service is forbidden by the eventual host, not enforced here.
    connect, probe and close must be invoked serially by its dedicated worker;
    cancel() is safe from an SCM control callback on another thread.
    """
    _SLUG = 'home-ras-test'

    def __init__(self, driver):
        self._driver = driver
        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._state = 'new'
        self._outcome = 'not-run'
        self._traffic = 'not-run'
        self._probe_attempted = False
        self._handle = None
        self._busy = False

    def snapshot(self):
        with self._lock:
            return {'state': self._state, 'outcome': self._outcome, 'traffic': self._traffic}

    def cancel(self):
        self._cancel.set()

    def _begin(self, states):
        with self._lock:
            if self._busy or self._state not in states:
                raise RuntimeError('invalid HOME RAS test transition')
            self._busy = True

    def connect(self):
        self._begin(('new',))
        with self._lock:
            self._state = 'connecting'
        try:
            handle = self._driver.connect(self._SLUG, self._cancel)
        except TunnelCleanupRequired as exc:
            with self._lock:
                self._handle = exc.handle
                self._state, self._outcome = 'cleanup-required', 'connection-failed'
        except AuthorizationRejected:
            with self._lock: self._state, self._outcome = 'finished', 'authentication-rejected'
        except TemporaryTunnelError:
            with self._lock: self._state, self._outcome = 'finished', 'connection-failed'
        except PermanentTunnelError:
            with self._lock: self._state, self._outcome = 'finished', 'configuration-failed'
        except BaseException:
            # Unknown driver failure may have acquired OS resources without
            # returning a handle. Never claim successful teardown or restart.
            with self._lock: self._state, self._outcome = 'blocked', 'unknown'
        else:
            with self._lock:
                if handle is None:
                    self._state, self._outcome = 'blocked', 'unknown'
                else:
                    self._handle = handle
                    self._state, self._outcome = 'connected', 'connected'
        finally:
            with self._lock: self._busy = False
        return self.snapshot()

    def probe(self, check):
        """Run an injected, separately reviewed route/traffic probe once.

        A positive result is probe evidence, not authenticated server identity.
        The eventual host must validate destination and route before sending.
        """
        if not callable(check): raise ValueError('invalid probe')
        self._begin(('connected',))
        try:
            with self._lock:
                if self._probe_attempted:
                    raise RuntimeError('HOME RAS probe already attempted')
                self._probe_attempted = True
            if self._cancel.is_set():
                result = 'not-run'
            else:
                try:
                    result = check()
                except BaseException:
                    result = 'unknown'
                if type(result) is not str or result not in ('success', 'failed', 'unknown'):
                    result = 'unknown'
            with self._lock: self._traffic = result
        finally:
            with self._lock: self._busy = False
        return self.snapshot()

    def close(self):
        """Disconnect only the owned handle. Uncertainty retains it for retry."""
        self._begin(('connected', 'cleanup-required'))
        with self._lock:
            handle = self._handle
            self._state = 'cleanup'
        try:
            self._driver.disconnect(self._SLUG, handle)
        except BaseException:
            with self._lock: self._state = 'cleanup-required'
        else:
            with self._lock:
                self._handle = None
                self._state = 'finished'
        finally:
            with self._lock: self._busy = False
        return self.snapshot()
