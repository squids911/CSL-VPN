"""Private one-shot HOME RAS controller, not connected to SCM or an IPC server.

A future host must authenticate the pipe and its client before invoking this
handler, keep this object/process alive while cleanup is uncertain, and never
log request buffers or Python exceptions. The default Windows factory is still
fail-closed; this module alone cannot enable a real HOME connection.
"""
from __future__ import annotations

import json
import threading

from .service_home_ras_protocol import parse_request
from .service_home_ras_test import create_windows_home_ras_test

_STATES = frozenset(('new', 'starting', 'connecting', 'connected', 'cleanup', 'cleanup-required', 'blocked', 'finished'))
_OUTCOMES = frozenset(('not-run', 'unknown', 'connected', 'authentication-rejected', 'connection-failed', 'configuration-failed'))
_TRAFFIC = frozenset(('not-run', 'success', 'failed', 'unknown'))


def _reply(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def _state(value):
    """Never trust a provider to return a field that may contain local data."""
    if type(value) is not dict:
        return {'state': 'blocked', 'outcome': 'unknown', 'traffic': 'unknown'}
    state, outcome, traffic = value.get('state'), value.get('outcome'), value.get('traffic')
    if (type(state) is not str or state not in _STATES or type(outcome) is not str or outcome not in _OUTCOMES
            or type(traffic) is not str or traffic not in _TRAFFIC):
        return {'state': 'blocked', 'outcome': 'unknown', 'traffic': 'unknown'}
    return {'state': state, 'outcome': outcome, 'traffic': traffic}


class HomeRasController:
    def __init__(self, test_id, *, _factory=create_windows_home_ras_test):
        from .service_home_ras_plan import make_plan
        if test_id is None: raise ValueError('explicit HOME test identity required')
        self._id = make_plan(test_id).test_id
        self._factory = _factory
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._lifetime_released = threading.Event()
        self._started = False
        self._starting = False
        self._cleaning = False
        self._faulted = False
        self._test = None
        self._final = {'state': 'new', 'outcome': 'not-run', 'traffic': 'not-run'}

    def handle(self, raw):
        """Fixed-shape replies, no input values or exception text are returned."""
        try:
            method, request = parse_request(raw)
        except BaseException:
            return _reply({'ok': False, 'error': 'invalid_request'})
        try:
            if method == 'status':
                return _reply({'ok': True, 'version': 1, **self.snapshot()})
            if method == 'stop':
                self.stop()
                return _reply({'ok': True, 'version': 1, 'accepted': True})
            if not self._start_validated(request):
                return _reply({'ok': False, 'error': 'already_started_or_stopped'})
            return _reply({'ok': True, 'version': 1, 'accepted': True})
        except BaseException:
            # Do not print, persist, or send exception text or request data.
            return _reply({'ok': False, 'error': 'operation_unavailable'})

    def snapshot(self):
        with self._lock:
            test = self._test
            faulted = self._faulted
            state = dict(self._final)
        if faulted:
            return {'state': 'blocked', 'outcome': 'unknown', 'traffic': 'unknown'}
        if test is None:
            return _state(state)
        try:
            return _state(test.snapshot())
        except BaseException:
            return {'state': 'blocked', 'outcome': 'unknown', 'traffic': 'unknown'}

    def _start_validated(self, request):
        # Called only after parse_request has validated the complete payload.
        from .service_home_ras_protocol import StartRequest
        if type(request) is not StartRequest: raise ValueError('invalid request')
        with self._lock:
            if self._started or self._stop.is_set():
                return False
            self._started = self._starting = True
            self._final = {'state': 'starting', 'outcome': 'not-run', 'traffic': 'not-run'}
        try:
            worker = threading.Thread(target=self._connect_worker, args=(request,), name='home-ras-connect', daemon=False)
            worker.start()
        except BaseException:
            with self._lock:
                self._starting = False
                self._faulted = True
                self._final = {'state': 'blocked', 'outcome': 'unknown', 'traffic': 'unknown'}
            raise
        return True

    def _connect_worker(self, request):
        test = None
        try:
            test = self._factory(self._id, request.profile())
            with self._lock:
                self._test = test
                cancel = self._stop.is_set()
            if cancel: test.cancel()
            test.connect()
            with self._lock:
                self._starting = False
                needs_cleanup = self._stop.is_set()
            if needs_cleanup:
                self._schedule_cleanup()
        except BaseException:
            # A failed factory/driver may have made changes before reporting an
            # error. Without an owned handle, do not call it a clean shutdown.
            with self._lock:
                self._starting = False
                self._faulted = True
                self._final = {'state': 'blocked', 'outcome': 'unknown', 'traffic': 'unknown'}
        finally:
            if test is not None:
                try:
                    # Same thread that called RasDial. If the attempt timed
                    # out with cleanup unresolved, it must not simply exit.
                    test.retain_dial_thread()
                except BaseException:
                    with self._lock: self._faulted = True
                    # A broken retention method is not proof of terminal RAS.
                    # Only independently confirmed release can unblock it.
                    self._lifetime_released.wait()

    def stop(self):
        with self._lock:
            self._stop.set()
            test = self._test
            starting = self._starting
        if test is not None:
            try:
                test.cancel()
            except BaseException:
                with self._lock: self._faulted = True
                return
        if test is not None and not starting:
            self._schedule_cleanup()

    def shutdown_safe(self):
        """Only a fully released test or an unused controller may stop SCM."""
        with self._lock:
            return (self._stop.is_set() and not self._faulted and not self._starting
                    and not self._cleaning and self._test is None
                    and self._final['state'] in ('new', 'finished'))

    def _schedule_cleanup(self):
        with self._lock:
            if self._faulted or self._cleaning or self._starting or self._test is None:
                return
            self._cleaning = True
        try:
            worker = threading.Thread(target=self._cleanup_worker, name='home-ras-cleanup', daemon=False)
        except BaseException:
            # Construction failed before any worker existed; a later stop can
            # safely retry. The owner is still retained.
            with self._lock: self._cleaning = False
            raise
        try:
            worker.start()
        except BaseException:
            # Starting a thread can have an uncertain outcome. Do not allow a
            # second cleanup worker to race it or claim a safe shutdown.
            with self._lock: self._faulted = True
            raise

    def _cleanup_worker(self):
        with self._lock: test = self._test
        try:
            state = _state(test.snapshot())
            if state['state'] in ('connected', 'cleanup-required'):
                state = _state(test.disconnect())
            if state['state'] == 'finished':
                test.release()
                with self._lock:
                    self._final = state
                    self._test = None  # drop local profile/secret references
                    self._lifetime_released.set()
        except BaseException:
            # Unexpected controller failures are distinct from an ordinary
            # cleanup-required result. Retain the object and block recovery.
            with self._lock: self._faulted = True
        finally:
            with self._lock: self._cleaning = False
