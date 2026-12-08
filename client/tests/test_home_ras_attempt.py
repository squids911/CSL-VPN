"""One-shot test orchestration with a fake OS; no network or VPN is used."""
import threading

import pytest

from cslvpn_client.service_home_ras_attempt import HomeRasAttempt
from cslvpn_client.service_tunnels import AuthorizationRejected, PermanentTunnelError, TemporaryTunnelError, TunnelCleanupRequired
from test_service_owned_l2tp import setup, OTHER


def test_real_owned_driver_with_fake_platform_preserves_unrelated_profile():
    backend, platform, journal, driver = setup()
    platform.entries['foreign'] = OTHER
    platform.calls.add('foreign')
    attempt = HomeRasAttempt(driver)
    assert attempt.connect() == {'state': 'connected', 'outcome': 'connected', 'traffic': 'not-run'}
    assert journal.entries()['home-ras-test']['phase'] == 'dialing'
    assert attempt.probe(lambda: 'success')['traffic'] == 'success'
    with pytest.raises(RuntimeError): attempt.probe(lambda: 'success')
    assert attempt.close() == {'state': 'finished', 'outcome': 'connected', 'traffic': 'success'}
    assert not journal.entries() and platform.entries == {'foreign': OTHER} and platform.calls == {'foreign'}
    assert b'psk-secret' not in backend.read()
    with pytest.raises(RuntimeError): attempt.connect()


def test_failed_dial_with_uncertain_cleanup_retains_handle_until_close_succeeds():
    _, platform, journal, driver = setup()
    platform.fail_dial = platform.fail_stop = True
    attempt = HomeRasAttempt(driver)
    assert attempt.connect()['state'] == 'cleanup-required'
    assert attempt.close()['state'] == 'cleanup-required'
    assert journal.entries()['home-ras-test']['phase'] == 'dialing' and platform.entries
    platform.fail_stop = False
    assert attempt.close()['state'] == 'finished'
    assert not journal.entries() and not platform.entries and not platform.calls


def test_unknown_create_must_never_delete_by_name():
    _, platform, journal, driver = setup()
    platform.fail_create = True
    attempt = HomeRasAttempt(driver)
    assert attempt.connect()['state'] == 'cleanup-required'
    assert attempt.close()['state'] == 'cleanup-required'
    assert journal.entries()['home-ras-test']['phase'] == 'creating'
    assert platform.entries


@pytest.mark.parametrize('exc,outcome', [(AuthorizationRejected('secret'), 'authentication-rejected'),
    (TemporaryTunnelError('secret'), 'connection-failed'),
    (PermanentTunnelError('secret'), 'configuration-failed')])
def test_documented_owned_driver_failures_are_fixed_and_do_not_echo_details(exc, outcome):
    class Driver:
        def connect(self, *args): raise exc
    state = HomeRasAttempt(Driver()).connect()
    assert state == {'state': 'finished', 'outcome': outcome, 'traffic': 'not-run'}
    assert 'secret' not in str(state)


def test_unknown_exception_blocks_and_no_cleanup_is_claimed():
    class Driver:
        def connect(self, *args): raise RuntimeError('private-error')
        def disconnect(self, *args): pytest.fail('no handle was returned')
    attempt = HomeRasAttempt(Driver())
    assert attempt.connect() == {'state': 'blocked', 'outcome': 'unknown', 'traffic': 'not-run'}
    with pytest.raises(RuntimeError): attempt.close()
    with pytest.raises(RuntimeError): attempt.connect()


def test_invalid_probe_and_probe_exceptions_do_not_prevent_cleanup():
    for value in ('invalid', None, True, {'sensitive': 'secret'}):
        _, platform, journal, driver = setup()
        attempt = HomeRasAttempt(driver); attempt.connect()
        assert attempt.probe(lambda: value)['traffic'] == 'unknown'
        assert attempt.close()['state'] == 'finished'
        assert not journal.entries() and not platform.entries
    _, platform, journal, driver = setup()
    attempt = HomeRasAttempt(driver); attempt.connect()
    def fail(): raise ValueError('secret')
    assert attempt.probe(fail)['traffic'] == 'unknown'
    assert attempt.close()['state'] == 'finished'
    assert not journal.entries() and not platform.entries


def test_cancellation_from_another_thread_does_not_force_close_owner():
    entered, resume = threading.Event(), threading.Event()
    class Driver:
        def connect(self, slug, cancel):
            entered.set()
            assert resume.wait(2)
            assert cancel.is_set()
            return object()  # a late successful handle still needs cleanup
        def disconnect(self, slug, handle): self.handle = handle
    driver = Driver()
    attempt = HomeRasAttempt(driver)
    thread = threading.Thread(target=attempt.connect)
    thread.start()
    assert entered.wait(2)
    attempt.cancel()
    with pytest.raises(RuntimeError): attempt.close()
    resume.set(); thread.join(2)
    assert not thread.is_alive() and attempt.snapshot()['state'] == 'connected'
    assert attempt.probe(lambda: pytest.fail('cancelled probe must not run'))['traffic'] == 'not-run'
    assert attempt.close()['state'] == 'finished' and driver.handle is not None
