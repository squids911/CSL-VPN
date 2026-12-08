import pytest

from cslvpn_client.service_pause_journal import PauseJournal

A = 'a' * 32
B = 'b' * 32


class Backend:
    def __init__(self): self.raw = None; self.fail = False
    def read(self): return self.raw
    def write_durable(self, raw):
        if self.fail: raise OSError('secret')
        self.raw = raw


def test_15_minutes_persist_and_no_premature_expiry():
    backend = Backend()
    journal = PauseJournal(backend)
    assert journal.status(None) == 'clear'
    journal.pause('timed', (A, 1000))
    reopened = PauseJournal(backend)
    assert reopened.status((A, 900999)) == 'paused'
    assert reopened.status((A, 901000)) == 'expired'
    assert reopened.status((A, 999)) == 'unknown'
    assert reopened.status((B, 9999999)) == 'unknown'
    assert reopened.status(None) == 'unknown'
    assert reopened.clear_if_expired((B, 9999999)) is False
    assert reopened.clear_if_expired((A, 900999)) is False
    assert reopened.clear_if_expired((A, 901000)) is True
    assert PauseJournal(backend).status(None) == 'clear'


def test_until_boot_requires_verified_different_boot():
    backend = Backend()
    journal = PauseJournal(backend)
    journal.pause('until_boot', (A, 1000))
    assert PauseJournal(backend).status((A, 99999999)) == 'paused'
    assert journal.status((A, 999)) == 'unknown'
    assert journal.status((B, 0)) == 'expired'
    assert journal.status(('not-valid', 1)) == 'unknown'


def test_failed_commit_is_poisoned_and_does_not_claim_clear():
    backend = Backend()
    journal = PauseJournal(backend)
    journal.pause('until_boot', (A, 1))
    backend.fail = True
    with pytest.raises(RuntimeError) as e: journal.resume_explicitly()
    assert 'secret' not in str(e.value)
    assert journal.status((B, 100)) == 'unknown'
    with pytest.raises(RuntimeError): journal.pause('timed', (A, 20))
    backend.fail = False
    assert PauseJournal(backend).status((A, 20)) == 'paused'


@pytest.mark.parametrize('raw', [b'', b'x' * 513, b'\xff', b'{}',
    b'{"version":1,"version":1,"mode":"timed","boot":"' + A.encode() + b'","started":0,"deadline":900000}',
    b'{"version":1,"mode":"timed","boot":"' + A.encode() + b'","started":0,"deadline":1}',
    b'{"version":true,"mode":"until_boot","boot":"' + A.encode() + b'","started":0,"deadline":null}'])
def test_bad_or_ambiguous_persisted_state_does_not_open(raw):
    backend = Backend(); backend.raw = raw
    with pytest.raises(ValueError): PauseJournal(backend)


def test_invalid_mode_clock_or_overflow_never_writes():
    backend = Backend(); journal = PauseJournal(backend)
    for mode, sample in [('bad', (A, 1)), ('timed', (A, True)),
                         ('timed', (A, (1 << 63) - 2)), ('until_boot', ('bad', 1))]:
        with pytest.raises(ValueError): journal.pause(mode, sample)
    assert backend.raw is None


def test_integrated_model_restores_pause_before_autoconnect_workers():
    from test_service_tunnels import Driver, wait_for
    from cslvpn_client.service_tunnels import TunnelController
    backend = Backend()
    journal = PauseJournal(backend)
    journal.pause('timed', (A, 1000))  # durable before worker construction
    after_service_restart = PauseJournal(backend)
    decision = after_service_restart.status((A, 1001))
    driver = Driver()
    ctl = TunnelController({'office': True}, driver, initial_paused=(decision != 'clear'))
    try:
        import time
        time.sleep(.05)
        assert driver.started == []
        assert not after_service_restart.clear_if_expired((A, 900999))
        assert after_service_restart.clear_if_expired((A, 901000))
        ctl.set_paused(False)  # only after successful durable clear
        wait_for(lambda: ctl.status('office')['state'] == 'connected')
    finally:
        assert ctl.close(2)


def test_failed_expiry_write_keeps_caller_fail_closed():
    backend = Backend(); journal = PauseJournal(backend)
    journal.pause('timed', (A, 0)); backend.fail = True
    with pytest.raises(RuntimeError): journal.clear_if_expired((A, 900000))
    assert journal.status((A, 900001)) == 'unknown'
    assert not journal.clear_if_expired((A, 900001))
