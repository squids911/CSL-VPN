"""Crash-safe prerequisites only: no actual enrollment is enabled here."""
import json
import threading

import pytest

from cslvpn_client.service_enrollment import (EnrollmentJournal, EnrollmentPending,
                                               MAX_JOURNAL_BYTES, _decode)


class Backend:
    def __init__(self, value=None):
        self.value = value
        self.fail_before = False
        self.fail_after = False
    def read(self):
        return self.value
    def write(self, raw):
        if self.fail_before:
            raise OSError('write failed')
        self.value = raw
        if self.fail_after:
            raise OSError('flush failed after write')
    def delete(self):
        if self.fail_before:
            raise OSError('delete failed')
        self.value = None
        if self.fail_after:
            raise OSError('flush failed after deletion')


def test_intent_precedes_network_and_survives_restart_without_secrets():
    backend = Backend()
    journal = EnrollmentJournal(backend)
    intent = journal.begin('https://vpn.example/', 'office')
    assert intent['server'] == 'https://vpn.example' and intent['network'] == 'office'
    assert len(intent['id']) == 32
    assert b'token' not in backend.value and b'password' not in backend.value
    restarted = EnrollmentJournal(backend)
    assert restarted.pending() == intent
    with pytest.raises(EnrollmentPending):
        restarted.begin('https://other.example', 'other')
    # No unauthenticated/GUI reset exists. finish is only a future internal
    # primitive after verified profile persistence or explicit reconciliation.
    with pytest.raises(EnrollmentPending):
        restarted.finish({**intent, 'id': 'a' * 32})
    assert restarted.pending() == intent
    restarted.finish(intent)
    assert EnrollmentJournal(backend).pending() is None


def test_failure_after_write_cannot_allow_blind_retry():
    backend = Backend()
    journal = EnrollmentJournal(backend)
    backend.fail_after = True
    with pytest.raises(OSError):
        journal.begin('https://example.test', 'office')
    backend.fail_after = False
    assert journal.pending()['network'] == 'office'
    with pytest.raises(EnrollmentPending):
        journal.begin('https://example.test', 'office')


def test_failure_before_write_prevents_post_and_delete_failure_keeps_marker():
    backend = Backend()
    journal = EnrollmentJournal(backend)
    backend.fail_before = True
    with pytest.raises(OSError):
        journal.begin('https://example.test', 'office')
    assert journal.pending() is None
    backend.fail_before = False
    intent = journal.begin('https://example.test', 'office')
    backend.fail_before = True
    with pytest.raises(OSError):
        journal.finish(intent)
    assert EnrollmentJournal(backend).pending() == intent
    with pytest.raises(EnrollmentPending):
        journal.begin('https://example.test', 'office')


def test_malformed_future_duplicate_or_unbounded_intent_never_overwritten():
    valid = {'version': 1, 'id': 'a' * 32, 'server': 'https://example.test', 'network': 'office'}
    invalid = [b'', b'\xff', b'{}', b'x' * (MAX_JOURNAL_BYTES + 1),
               b'{"version":1,"version":1}',
               json.dumps({**valid, 'version': 2}).encode(),
               json.dumps({**valid, 'server': 'https://user:pass@example.test'}).encode(),
               json.dumps({**valid, 'password': 'fake-secret'}).encode(),
               json.dumps({**valid, 'network': '../office'}).encode()]
    for raw in invalid:
        backend = Backend(raw)
        with pytest.raises(ValueError):
            EnrollmentJournal(backend)
        assert backend.value == raw
        with pytest.raises(ValueError):
            _decode(raw)
    journal = EnrollmentJournal(Backend())
    for url, slug in [('http://public.example', 'office'), ('https://user:pass@example.test', 'office'),
                      ('https://example.test', '../office'), ('https://example.test', 'x' * 33)]:
        with pytest.raises(ValueError):
            journal.begin(url, slug)


def test_concurrent_begins_do_not_create_two_intents():
    backend = Backend()
    journal = EnrollmentJournal(backend)
    barrier = threading.Barrier(3)
    outcomes = []
    def start(slug):
        barrier.wait()
        try:
            outcomes.append(journal.begin('https://example.test', slug))
        except EnrollmentPending:
            outcomes.append('blocked')
    threads = [threading.Thread(target=start, args=(name,)) for name in ('one', 'two')]
    for thread in threads: thread.start()
    barrier.wait()
    for thread in threads: thread.join(timeout=2)
    assert all(not thread.is_alive() for thread in threads)
    assert len(outcomes) == 2 and outcomes.count('blocked') == 1
    record = next(outcome for outcome in outcomes if isinstance(outcome, dict))
    assert journal.pending() == record
