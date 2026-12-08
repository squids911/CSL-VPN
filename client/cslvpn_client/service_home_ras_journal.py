"""Exclusive HOME RAS journal reservation, not wired to the service.

Only a validated test ID can select a location. The platform boundary must
atomically create a new protected test key, fail if it exists, and return a
backend implementing read/write_durable/close. This coordinator never deletes
keys, never reuses an existing key, and never modifies a production journal.
A missing/uncertain durable write poisons the journal via RasOwnershipJournal.

An experimental Windows file platform is implemented separately under the
protected SYSTEM profile. It has not been wired into a service or verified on
Windows; it does not yet support reopening after a crash. The actual HOME RAS
test remains disabled.
"""
from __future__ import annotations

from .service_home_ras_plan import make_plan
from .service_ras_journal import RasOwnershipJournal


class HomeRasJournal:
    """Bind an existing RAS journal implementation to an exclusive namespace.

    `platform` is an injected security boundary, not a user-supplied callback in
    the final host. Its create_only() must return a fresh verified backend or
    raise without modifying pre-existing resources. Production code must not
    pass the ordinary WindowsRasJournalBackend: it can open/change an existing
    key and thus is not an exclusive reservation implementation.
    """
    def __init__(self, test_id, platform):
        if test_id is None:
            raise ValueError('explicit HOME test identity required')
        plan = make_plan(test_id)
        backend = platform.create_only(plan.test_id)
        try:
            # A fresh reservation must be empty. If the platform cannot prove
            # this, refuse to repurpose it even when the bytes happen to decode.
            if backend.read() is not None:
                raise RuntimeError('HOME RAS journal was not empty')
            journal = RasOwnershipJournal(backend)
            if journal.entries():
                raise RuntimeError('HOME RAS journal changed during reservation')
        except BaseException:
            backend.close()
            raise
        self._backend, self._journal, self._closed = backend, journal, False
        self.test_id = plan.test_id

    @property
    def journal(self):
        if self._closed:
            raise RuntimeError('HOME RAS journal is closed')
        return self._journal

    def close(self):
        """Close only a healthy empty journal; never discard unresolved ownership."""
        if not self._closed:
            # A poisoned journal or any reservation means cleanup is unresolved.
            # Keep the handle and owner process alive; callers must not turn an
            # uncertain RAS operation into an apparently clean shutdown.
            if self._journal.entries():
                raise RuntimeError('HOME RAS ownership remains unresolved')
            self._closed = True
            self._backend.close()
