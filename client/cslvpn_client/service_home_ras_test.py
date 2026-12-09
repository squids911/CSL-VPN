"""Assemble a one-shot HOME L2TP test with an injected isolated journal.

This module has no executable or credential-reading entry point. Its Windows
factory is deliberately disabled until secure service installation, secret
transfer, shared SYSTEM phonebook coordination, and crash recovery are ready.
"""
from __future__ import annotations

import threading

from .service_home_ras_attempt import HomeRasAttempt
from .service_home_ras_journal import HomeRasJournal
from .service_home_ras_plan import require_actual_test_enabled
from .service_l2tp_config import parse_l2tp_config
from .service_owned_l2tp import OwnedL2tpDriver


class HomeRasTest:
    """Own the test journal, driver and session until confirmed cleanup.

    The profile is held only in memory. Construction validates it before any
    journal is created. `platform` and `journal_platform` are trusted adapters;
    this class does not itself establish Windows isolation or binary trust.
    """
    def __init__(self, test_id, profile, *, platform, journal_platform):
        if test_id is None:
            raise ValueError('explicit HOME test identity required')
        # Validate before creating a directory or journal, without echoing
        # raw profile data. It is validated again by the owned RAS driver.
        parse_l2tp_config(profile)
        self._holder = HomeRasJournal(test_id, journal_platform)
        try:
            driver = OwnedL2tpDriver(self._holder.journal, platform, lambda _slug: profile)
            self._attempt = HomeRasAttempt(driver)
        except BaseException:
            self._holder.close()
            raise
        self._lock = threading.Lock()
        self._busy = False
        self._closed = False
        self._last_snapshot = None
        self._released = threading.Event()

    def snapshot(self):
        with self._lock:
            attempt, final = self._attempt, self._last_snapshot
        return dict(final) if attempt is None else attempt.snapshot()

    def _run(self, action):
        with self._lock:
            if self._closed or self._busy:
                raise RuntimeError('HOME RAS test unavailable')
            self._busy = True
        try:
            return action()
        finally:
            with self._lock:
                self._busy = False

    def connect(self):
        return self._run(lambda: self._attempt.connect())

    def probe(self, check):
        return self._run(lambda: self._attempt.probe(check))

    def cancel(self):
        # Never wait for a blocked native call from an SCM control callback.
        with self._lock:
            attempt = self._attempt
        if attempt is not None:
            attempt.cancel()

    def disconnect(self):
        return self._run(lambda: self._attempt.close())

    def retain_dial_thread(self):
        """Keep the RasDial calling thread alive until success or safe release.

        An unconfirmed cancellation/timeout is not a terminal RAS notification.
        The control host calls this from the same thread as connect(); another
        worker may perform a verified disconnect and release. Unknown states or
        failed snapshots wait indefinitely rather than terminating that thread.
        This is not crash/reboot recovery and cannot stop process termination.
        """
        try:
            state = self.snapshot()['state']
        except BaseException:
            state = 'blocked'
        if state not in ('new', 'connected', 'finished'):
            self._released.wait()

    def release(self):
        """Release handles only when no operation or journal ownership remains."""
        with self._lock:
            if self._closed:
                return
            if self._busy:
                raise RuntimeError('HOME RAS test operation in progress')
            self._busy = True
        try:
            final = self._attempt.snapshot()
            if final['state'] not in ('new', 'finished'):
                raise RuntimeError('HOME RAS test is not cleanly stopped')
            # HomeRasJournal also refuses pending/poisoned journal state.
            self._holder.close()
            with self._lock:
                self._closed = True
                self._last_snapshot = final
                # Drop this coordinator's references to in-memory credentials.
                # Immutable Python strings cannot be reliably zeroized.
                self._attempt = None
                self._released.set()
        finally:
            with self._lock:
                self._busy = False


def create_windows_home_ras_test(test_id, profile):
    """Fail closed: adapters exist but safe service integration does not."""
    require_actual_test_enabled()
    # Not reachable until an explicit future change addresses the blockers.
    from .service_home_ras_file import WindowsHomeRasFilePlatform
    from .service_l2tp_windows import WindowsSystemL2tpProfiles
    return HomeRasTest(test_id, profile, platform=WindowsSystemL2tpProfiles(),
                       journal_platform=WindowsHomeRasFilePlatform())
