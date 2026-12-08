"""Composition with fake RAS and journal; never opens Windows or the network."""
import threading
from types import SimpleNamespace

import pytest

from cslvpn_client.service_home_ras_test import HomeRasTest, create_windows_home_ras_test
from test_service_owned_l2tp import Platform, profile, OTHER
from test_service_ras_journal import Backend

TEST_ID = '0123456789abcdef0123456789abcdef'


class JournalBackend(Backend):
    def __init__(self): super().__init__(); self.closed = False
    def close(self): self.closed = True


class JournalPlatform:
    def __init__(self): self.backend = JournalBackend(); self.created = []
    def create_only(self, test_id):
        self.created.append(test_id)
        return self.backend


def test_full_composition_preserves_foreign_vpn_and_never_persists_secrets():
    platform, disk = Platform(), JournalPlatform()
    platform.entries['foreign'] = OTHER
    platform.calls.add('foreign')
    test = HomeRasTest(TEST_ID, profile('softether-l2tp'), platform=platform, journal_platform=disk)
    assert test.connect()['state'] == 'connected'
    assert disk.created == [TEST_ID] and b'psk-secret' not in disk.backend.raw
    assert b'Password=pass' not in disk.backend.raw
    with pytest.raises(RuntimeError): test.release()
    assert test.probe(lambda: 'success')['traffic'] == 'success'
    assert test.disconnect()['state'] == 'finished'
    test.release()
    assert disk.backend.closed and test.snapshot()['state'] == 'finished'
    assert test._attempt is None  # coordinator no longer retains profile closure
    assert platform.entries == {'foreign': OTHER} and platform.calls == {'foreign'}
    with pytest.raises(RuntimeError): test.connect()
    test.release()  # idempotent


def test_unknown_cleanup_blocks_release_and_keeps_the_live_handle():
    platform, disk = Platform(), JournalPlatform()
    platform.fail_dial = platform.fail_stop = True
    test = HomeRasTest(TEST_ID, profile(), platform=platform, journal_platform=disk)
    assert test.connect()['state'] == 'cleanup-required'
    assert test.disconnect()['state'] == 'cleanup-required'
    with pytest.raises(RuntimeError): test.release()
    assert not disk.backend.closed and disk.backend.raw and platform.entries
    platform.fail_stop = False
    assert test.disconnect()['state'] == 'finished'
    test.release()
    assert disk.backend.closed and not platform.entries


def test_uncertain_journal_write_blocks_release_even_without_a_handle():
    platform, disk = Platform(), JournalPlatform()
    disk.backend.fail = True
    test = HomeRasTest(TEST_ID, profile(), platform=platform, journal_platform=disk)
    assert test.connect()['state'] == 'blocked'
    with pytest.raises(RuntimeError): test.release()
    assert disk.backend.raw and not disk.backend.closed
    assert not platform.entries and not platform.calls


def test_invalid_input_rejected_before_any_journal_creation():
    disk = JournalPlatform()
    with pytest.raises(ValueError): HomeRasTest(TEST_ID, SimpleNamespace(enrolled=False), platform=Platform(), journal_platform=disk)
    with pytest.raises(ValueError): HomeRasTest(None, profile(), platform=Platform(), journal_platform=disk)
    with pytest.raises(ValueError): HomeRasTest('../bad', profile(), platform=Platform(), journal_platform=disk)
    assert disk.created == []


def test_native_windows_factory_is_explicitly_disabled():
    with pytest.raises(RuntimeError, match='not implemented or approved'):
        create_windows_home_ras_test(TEST_ID, profile())


def test_release_and_second_operation_cannot_race_connection_but_cancel_can():
    entered, resume = threading.Event(), threading.Event()
    platform, disk = Platform(), JournalPlatform()
    original = platform.start
    def blocking_start(*args):
        original(*args); entered.set(); assert resume.wait(2)
    platform.start = blocking_start
    test = HomeRasTest(TEST_ID, profile(), platform=platform, journal_platform=disk)
    thread = threading.Thread(target=test.connect)
    thread.start()
    assert entered.wait(2)
    with pytest.raises(RuntimeError): test.release()
    with pytest.raises(RuntimeError): test.disconnect()
    assert not disk.backend.closed
    test.cancel(); resume.set(); thread.join(2)
    assert not thread.is_alive()
    # Fake session notices cancel, driver safely cleans its owned profile.
    assert test.snapshot()['state'] == 'finished'
    test.release()
    assert disk.backend.closed and not platform.entries
