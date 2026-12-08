"""Per-network tunnel lifecycle coordination for the future service backend.

This module does not invoke OS commands or a network API. A driver must return a
handle for every tunnel it creates, including a late success after cancellation;
otherwise the controller cannot undo side effects. Driver methods must be
bounded and must never leak credentials through exceptions or logs. Integration
must not release the machine-wide core lease until ``close`` returns True.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


class TemporaryTunnelError(Exception):
    """A transient network/dependency problem may be retried with backoff."""


class AuthorizationRejected(Exception):
    """Explicit server denial; never retry automatically or use cached keys."""


class PermanentTunnelError(Exception):
    """Invalid profile or unsupported operation; requires operator action."""


class TunnelCleanupRequired(Exception):
    """An operation failed after acquiring resources; cleanup is mandatory.

    The handle is deliberately opaque and never printed or sent over IPC.
    """
    def __init__(self, handle, *, retry=False):
        if handle is None or type(retry) is not bool:
            raise ValueError('invalid cleanup state')
        super().__init__('tunnel cleanup required')
        self.handle = handle
        self.retry = retry


@dataclass
class _Network:
    desired: bool = False
    phase: str = 'idle'
    generation: int = 0
    handle: object = None
    handle_generation: int = -1
    after_cleanup_retry: bool = False
    after_cleanup_error: bool = False
    after_cleanup_blocked: bool = False
    recovery_retry: bool = False
    cancel: threading.Event = field(default_factory=threading.Event)
    retry_at: float = 0.0
    attempts: int = 0
    thread: threading.Thread | None = None
    retired: bool = False


class TunnelController:
    """Serialize operations per network; allow different networks in parallel.

    Status is deliberately non-secret and is not evidence of a WG handshake.
    On disconnect while a connection is in progress the old generation is
    cancelled; a late success is *always* removed before any new connection.
    Desired state is in memory: manual disconnect lasts until service restart.
    """

    def __init__(self, networks, driver, *, global_auto=True, auto_reconnect=True, initial_paused=False,
                 delays=(5.0, 10.0, 20.0, 40.0, 60.0), health_interval=20.0,
                 clock=time.monotonic):
        if (type(global_auto) is not bool or type(auto_reconnect) is not bool or type(initial_paused) is not bool
                or type(networks) is not dict or len(networks) > 8
                or not delays or any(type(d) not in (int, float) or d <= 0 for d in delays)
                or type(health_interval) not in (int, float) or health_interval <= 0):
            raise ValueError('invalid tunnel controller configuration')
        from .service_runtime import valid_network_id
        if any(not valid_network_id(slug) or type(enabled) is not bool for slug, enabled in networks.items()):
            raise ValueError('invalid network configuration')
        self._condition = threading.Condition(threading.RLock())
        self._states = {slug: _Network(desired=global_auto and enabled) for slug, enabled in networks.items()}
        self._driver = driver
        self._delays = tuple(delays)
        self._health_interval = health_interval
        self._clock = clock
        self._closed = False
        # In-memory primitive only, deliberately not exposed by IPC or UI.
        # Durable pause intent and startup ordering are required before use.
        self._paused = initial_paused
        self._auto_reconnect = auto_reconnect
        # One bounded thread per configured network avoids one slow network
        # blocking the rest; no thread is spawned by unauthenticated IPC.
        started = []
        try:
            for slug, state in self._states.items():
                state.thread = threading.Thread(target=self._worker, args=(slug, state),
                                                name='cslvpn-tunnel-' + slug, daemon=True)
                state.thread.start()
                started.append(state.thread)
        except BaseException:
            # Never abandon earlier workers if starting a later one failed.
            with self._condition:
                self._closed = True
                for state in self._states.values():
                    state.desired = False
                    state.cancel.set()
                self._condition.notify_all()
            for thread in started:
                thread.join()
            raise

    def inactive(self, slug):
        with self._condition:
            state = self._states.get(slug)
            if state is None:
                raise ValueError('unknown network')
            return (not state.desired and state.handle is None
                    and state.phase in {'idle', 'blocked', 'error'})

    def add_network(self, slug):
        from .service_runtime import valid_network_id
        if not valid_network_id(slug):
            raise ValueError('invalid network identifier')
        with self._condition:
            if self._closed or slug in self._states or len(self._states) >= 8:
                raise RuntimeError('network unavailable')
            state = _Network()
            self._states[slug] = state
            state.thread = threading.Thread(target=self._worker, args=(slug, state),
                                            name='cslvpn-tunnel-' + slug, daemon=True)
            try:
                state.thread.start()
            except BaseException:
                del self._states[slug]
                raise

    def remove_inactive(self, slug):
        with self._condition:
            if self._closed:
                raise RuntimeError('controller closed')
            state = self._states.get(slug)
            if (state is None or state.desired or state.handle is not None
                    or state.phase not in {'idle', 'blocked', 'error'}):
                raise RuntimeError('network is active')
            state.retired = True
            del self._states[slug]
            self._condition.notify_all()

    def status(self, slug):
        with self._condition:
            state = self._states.get(slug)
            if state is None:
                raise ValueError('unknown network')
            return {'state': state.phase, 'desired': state.desired}

    def set_desired(self, slug, desired):
        if type(desired) is not bool:
            raise ValueError('invalid desired state')
        with self._condition:
            if self._closed:
                raise RuntimeError('controller closed')
            state = self._states.get(slug)
            if state is None:
                raise ValueError('unknown network')
            # Explicit reconnect is idempotent, and manual disconnect cancels
            # both queued retry and any in-flight connect or health operation.
            if state.desired != desired or (desired and state.phase in {'blocked', 'error'}):
                state.generation += 1
                state.cancel.set()
                state.cancel = threading.Event()
                state.desired = desired
                state.retry_at = 0.0
                state.attempts = 0
                state.after_cleanup_retry = False
                state.after_cleanup_error = False
                state.after_cleanup_blocked = False
                state.recovery_retry = False
                state.phase = ('idle' if desired and self._paused and state.handle is None
                               else 'cleanup' if desired and self._paused
                               else 'connecting' if desired
                               else 'disconnecting' if state.handle or state.phase == 'connecting' else 'idle')
            self._condition.notify_all()
            return {'state': state.phase, 'desired': state.desired}

    def set_paused(self, paused):
        """In-memory lifecycle primitive; no persisted timer or public API yet.

        Pause does not lose desired state. Active and late-created owned handles
        must be removed before workers sleep; a failed cleanup remains blocking.
        Manual disconnect while paused changes desired state and wins on resume.
        A caller must first make pause intent durable and restore it *before*
        workers start; this method alone is not a user-facing pause feature.
        """
        if type(paused) is not bool:
            raise ValueError('invalid pause request')
        with self._condition:
            if self._closed:
                raise RuntimeError('controller closed')
            if self._paused == paused:
                return
            self._paused = paused
            if paused:
                for state in self._states.values():
                    # Invalidate an in-flight connect/health, retaining any
                    # eventual handle so the worker must tear it down.
                    if state.desired:
                        state.generation += 1
                        state.cancel.set()
                        state.cancel = threading.Event()
                        state.retry_at = 0.0
                        state.recovery_retry = False
                        # Preserve pending permanent errors / revocations.
                        state.after_cleanup_retry = False
                        if state.handle is not None:
                            state.phase = 'cleanup'
                        elif state.phase not in {'blocked', 'error'}:
                            state.phase = 'idle'
            self._condition.notify_all()

    def request_verified_recovery(self, slug):
        """Schedule recovery for a connected, owned tunnel after verified failure.

        This is an internal primitive, not an IPC operation or a network-change
        detector. Its caller must independently establish a failed data path with
        a trustworthy, adapter-bound probe; adapter status, stale handshake or a
        network-change event alone are insufficient. No production caller exists.
        Never resurrect a manually disconnected or permanently blocked network.
        """
        with self._condition:
            if self._closed:
                raise RuntimeError('controller closed')
            state = self._states.get(slug)
            if state is None:
                raise ValueError('unknown network')
            if (self._paused or not self._auto_reconnect or not state.desired or state.phase != 'connected'
                    or state.handle is None or state.handle_generation != state.generation):
                return False
            state.generation += 1
            state.cancel.set()
            state.cancel = threading.Event()
            state.after_cleanup_retry = True
            state.after_cleanup_error = False
            state.after_cleanup_blocked = False
            state.retry_at = 0.0
            state.phase = 'cleanup'
            self._condition.notify_all()
            return True

    def set_auto_reconnect(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('invalid auto-reconnect setting')
        with self._condition:
            if self._closed:
                raise RuntimeError('controller closed')
            self._auto_reconnect = enabled
            if not enabled:
                for state in self._states.values():
                    # Cleanup must still finish even if reconnection is disabled.
                    if state.after_cleanup_retry:
                        state.after_cleanup_retry = False
                        state.after_cleanup_error = True
                    # Stop an automatic recovery waiting for its retry deadline.
                    # A connect already in progress is allowed to complete; on
                    # failure it will not schedule another automatic retry.
                    if state.recovery_retry and state.phase == 'retrying' and state.handle is None:
                        state.desired = False
                        state.phase = 'error'
                        state.retry_at = 0.0
                        state.recovery_retry = False
            self._condition.notify_all()

    def close(self, timeout=None):
        """Cancel, disconnect and join. False means work is still in flight.

        If False is returned the owner must keep the process/lease alive until
        a later call returns True; it must not start a second tunnel owner.
        """
        if timeout is not None and (type(timeout) not in (int, float) or timeout < 0):
            raise ValueError('invalid timeout')
        with self._condition:
            if not self._closed:
                self._closed = True
                for state in self._states.values():
                    state.desired = False
                    state.generation += 1
                    state.cancel.set()
                self._condition.notify_all()
            threads = [s.thread for s in self._states.values()]
        deadline = None if timeout is None else time.monotonic() + timeout
        for thread in threads:
            thread.join(None if deadline is None else max(0.0, deadline - time.monotonic()))
        return all(not thread.is_alive() for thread in threads)

    def _retry(self, state):
        delay = self._delays[min(state.attempts, len(self._delays) - 1)]
        state.attempts += 1
        state.retry_at = self._clock() + delay
        state.phase = 'retrying'

    def _worker(self, slug, state):
        while True:
            with self._condition:
                now = self._clock()
                if state.retired:
                    return
                if state.handle is not None and (not state.desired or self._closed or state.phase == 'cleanup'
                                                 or state.handle_generation != state.generation):
                    action, handle, gen, cancel = 'disconnect', state.handle, state.generation, state.cancel
                    if state.retry_at > now:
                        self._condition.wait(state.retry_at - now)
                        continue
                    state.phase = 'disconnecting'
                elif self._closed:
                    state.phase = 'idle'
                    return
                elif self._paused:
                    if state.phase not in {'blocked', 'error'}:
                        state.phase = 'idle'
                    self._condition.wait()
                    continue
                elif not state.desired:
                    if state.phase == 'disconnecting':
                        state.phase = 'idle'
                        self._condition.notify_all()
                    self._condition.wait()
                    continue
                elif state.retry_at > now:
                    self._condition.wait(state.retry_at - now)
                    continue
                elif state.handle is None:
                    action, handle, gen, cancel = 'connect', None, state.generation, state.cancel
                    state.phase = 'connecting'
                else:
                    # The wait can be interrupted immediately by a command.
                    self._condition.wait(self._health_interval)
                    if self._closed or not state.desired or state.generation != state.handle_generation:
                        continue
                    action, handle, gen, cancel = 'health', state.handle, state.generation, state.cancel
            try:
                if action == 'connect':
                    result = self._driver.connect(slug, cancel)
                    if result is None:
                        raise PermanentTunnelError()
                elif action == 'disconnect':
                    self._driver.disconnect(slug, handle)
                    result = None
                else:
                    result = self._driver.alive(slug, handle)
                    if type(result) is not bool:
                        raise PermanentTunnelError()
            except BaseException as exc:
                with self._condition:
                    if action == 'disconnect':
                        # Preserve the handle and retry; never claim success or
                        # start another owner while teardown is uncertain.
                        self._retry(state)
                        state.phase = 'cleanup'
                    elif action == 'connect' and isinstance(exc, TunnelCleanupRequired):
                        # A failed install may still have created a service. Keep
                        # ownership even if cancellation or shutdown raced it.
                        state.handle = exc.handle
                        state.handle_generation = gen
                        current = state.generation == gen and state.desired and not self._closed
                        state.after_cleanup_retry = current and exc.retry and self._auto_reconnect
                        state.after_cleanup_error = current and not state.after_cleanup_retry
                        state.phase = 'cleanup'
                        state.retry_at = 0.0
                    elif (action == 'health' and isinstance(exc, AuthorizationRejected)
                          and state.handle is handle and state.desired and not self._closed):
                        # A definitive revocation of the still-owned handle
                        # must win even if pause invalidated its generation.
                        state.desired = False
                        state.after_cleanup_retry = False
                        state.after_cleanup_error = False
                        state.after_cleanup_blocked = True
                        state.phase = 'cleanup'
                        state.retry_at = 0.0
                    elif state.generation != gen or self._closed:
                        continue
                    elif action == 'health':
                        # Unknown health must not tear down a functioning VPN.
                        state.phase = 'connected'
                    elif isinstance(exc, AuthorizationRejected):
                        state.desired = False
                        state.phase = 'blocked'
                    elif isinstance(exc, TemporaryTunnelError):
                        if state.recovery_retry and not self._auto_reconnect:
                            state.desired = False
                            state.recovery_retry = False
                            state.phase = 'error'
                        else:
                            self._retry(state)
                    else:
                        state.desired = False
                        state.phase = 'error'
                    self._condition.notify_all()
                continue
            with self._condition:
                if action == 'connect':
                    # Record even stale handles before cleanup, so disconnect
                    # failures cannot lose ownership of an installed tunnel.
                    state.handle = result
                    state.handle_generation = gen
                    if state.generation != gen or self._closed or not state.desired:
                        state.phase = 'cleanup'
                        state.retry_at = 0.0
                    else:
                        state.phase = 'connected'
                        state.attempts = 0
                        state.retry_at = 0.0
                        state.recovery_retry = False
                elif action == 'disconnect':
                    state.handle = None
                    state.handle_generation = -1
                    state.retry_at = 0.0
                    if state.after_cleanup_blocked and not self._closed:
                        state.after_cleanup_blocked = False
                        state.desired = False
                        state.phase = 'blocked'
                    elif state.after_cleanup_error and state.desired and not self._closed:
                        state.after_cleanup_error = False
                        state.desired = False
                        state.phase = 'error'
                    elif state.after_cleanup_retry and state.desired and not self._closed:
                        state.after_cleanup_retry = False
                        state.recovery_retry = True
                        self._retry(state)
                    else:
                        state.attempts = 0
                        state.phase = 'connecting' if state.desired and not self._closed else 'idle'
                elif state.generation != gen or self._closed or not state.desired:
                    pass  # next iteration will remove the handle
                elif result is False:
                    state.after_cleanup_retry = self._auto_reconnect
                    state.after_cleanup_error = not self._auto_reconnect
                    state.phase = 'cleanup'
                    state.retry_at = 0.0
                self._condition.notify_all()
