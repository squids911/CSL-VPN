"""Bounded, non-blocking jobs for the experimental service application.

Workers are daemon threads because a stuck DNS resolver cannot be cancelled in
Python. Only read-only discovery is currently registered; workers must never
modify the profile or manage tunnels after close() has been called.
"""
from __future__ import annotations

import copy
import secrets
import threading
import time

MAX_ACTIVE = 2
MAX_JOBS = 8
JOB_TTL = 120.0


class JobUnavailable(RuntimeError):
    pass


class DiscoveryJobs:
    def __init__(self, discover, *, clock=time.monotonic):
        self._discover = discover
        self._clock = clock
        self._lock = threading.Lock()
        self._jobs = {}
        # Includes invalidated workers until they actually exit. A DNS call may
        # outlive its public job, so clearing the result cache is not cancellation.
        self._active = 0
        self._closed = False

    def start(self, *args) -> str:
        with self._lock:
            if self._closed:
                raise JobUnavailable('closed')
            self._prune()
            # Keep the newest completed results; do not let repeated refreshes
            # lock out discovery for the whole TTL.
            while len(self._jobs) >= MAX_JOBS:
                finished = [(job['finished'], key) for key, job in self._jobs.items()
                            if job['finished'] is not None]
                if not finished:
                    break
                del self._jobs[min(finished)[1]]
            if (len(self._jobs) >= MAX_JOBS
                    or self._active >= MAX_ACTIVE):
                raise JobUnavailable('busy')
            while True:
                job_id = secrets.token_hex(16)
                if job_id not in self._jobs:
                    break
            job = self._jobs[job_id] = {'state': 'running', 'finished': None}
            worker = threading.Thread(target=self._run, args=(job_id, job, args),
                                      name='cslvpn-discovery', daemon=True)
            self._active += 1
            try:
                worker.start()
            except Exception:
                self._active -= 1
                del self._jobs[job_id]
                raise JobUnavailable('worker unavailable') from None
            return job_id

    def _run(self, job_id, job, args):
        try:
            result = self._discover(*args)
            outcome = {'state': 'complete', 'result': result, 'finished': self._clock()}
        except BaseException:
            # Even abnormal worker termination must release the active slot.
            # Never echo server responses, URLs, exceptions or credentials.
            outcome = {'state': 'error', 'finished': self._clock()}
        with self._lock:
            self._active -= 1
            if not self._closed and self._jobs.get(job_id) is job:
                self._jobs[job_id] = outcome

    def invalidate(self) -> None:
        """Forget old results without freeing slots held by running workers."""
        with self._lock:
            self._jobs.clear()

    def get(self, job_id: object) -> dict:
        if (type(job_id) is not str or len(job_id) != 32
                or any(ch not in '0123456789abcdef' for ch in job_id)):
            raise ValueError('invalid job identifier')
        with self._lock:
            self._prune()
            job = self._jobs.get(job_id)
            if self._closed or job is None:
                raise JobUnavailable('unknown job')
            public = {'state': job['state']}
            if job['state'] == 'complete':
                public['result'] = copy.deepcopy(job['result'])
            return public

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._jobs.clear()

    def _prune(self) -> None:
        now = self._clock()
        for key, job in list(self._jobs.items()):
            if job['finished'] is not None and now - job['finished'] >= JOB_TTL:
                del self._jobs[key]
