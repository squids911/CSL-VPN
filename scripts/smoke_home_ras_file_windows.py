"""Real Windows file-I/O smoke with synthetic data in this run's checkout.

It never touches systemprofile, service installation, RAS, VPN, or credentials.
The unique directory and small fake journal are intentionally retained; only
native read/write/flush are exercised, NOT SYSTEM ACL or crash recovery.
"""
from __future__ import annotations

import ctypes as c
import os
import secrets
import sys
from pathlib import Path
from types import SimpleNamespace

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / 'client'))
from cslvpn_client.service_home_ras_file import _FileJournalBackend, _io_api
from cslvpn_client.service_home_ras_journal import HomeRasJournal
from cslvpn_client.service_home_ras_test import HomeRasTest
from cslvpn_client.service_wireguard_windows import _api, _INVALID_HANDLE


def main():
    if os.name != 'nt':
        print('::error::HOME native file-I/O check requires Windows')
        return 1
    backend = None
    try:
        test_id = secrets.token_hex(16)
        directory = root / ('home-ras-file-test-' + test_id)
        directory.mkdir()  # Must not reuse or clean an existing directory.
        k, _ = _api()
        _io_api(k)
        # Synthetic data only, unprivileged checkout. No security descriptor is
        # supplied, so this test does not exercise the SYSTEM ACL implementation.
        handle = k.CreateFileW(str(directory / 'fake-ownership.bin'), 0xC0020000,
                               1, None, 1, 0x00200080, None)
        if handle == _INVALID_HANDLE:
            raise OSError('test file creation failed')
        backend = _FileJournalBackend(k, handle)
        class SyntheticPlatform:
            def create_only(self, candidate):
                if candidate != test_id: raise ValueError('identity mismatch')
                return backend
        holder = HomeRasJournal(test_id, SyntheticPlatform())
        journal = holder.journal
        name = journal.reserve('home-ras-test', available=lambda _: True)
        journal.begin_create('home-ras-test', name)
        journal.created('home-ras-test', name, 'a57c3e29-c48a-4cdc-b371-86749d2f1b10')
        journal.begin_dial('home-ras-test', name)
        assert backend.read() and journal.entries()['home-ras-test']['phase'] == 'dialing'
        # Purely synthetic: no RAS handle was ever created in this smoke.
        journal.stopped('home-ras-test', name, verified_closed=lambda *_: True)
        journal.release_if_absent('home-ras-test', name, absent=lambda *_: True)
        assert journal.entries() == {}
        holder.close()
        backend = None

        # Exercise the real orchestration and journal with an in-memory fake
        # RAS adapter: still no RAS calls, service, connection or traffic.
        handle = k.CreateFileW(str(directory / 'fake-integrated-ownership.bin'), 0xC0020000,
                               1, None, 1, 0x00200080, None)
        if handle == _INVALID_HANDLE:
            raise OSError('test file creation failed')
        backend = _FileJournalBackend(k, handle)
        class Session:
            def __init__(self): self.done = False
            def wait_connected(self, cancel):
                if cancel.is_set(): raise RuntimeError('synthetic cancelled')
            def closed(self): return self.done
        class SyntheticRas:
            def __init__(self): self.entries = {}
            def available(self, candidate): return candidate not in self.entries
            def create(self, candidate, config): self.entries[candidate] = 'a57c3e29-c48a-4cdc-b371-86749d2f1b10'
            def identity(self, candidate): return self.entries.get(candidate)
            def new_session(self): return Session()
            def start(self, session, candidate, config): pass
            def stop(self, candidate, session): session.done = True
            def remove_owned(self, candidate, guid):
                assert self.entries.get(candidate) == guid
                del self.entries[candidate]
        adapter = SyntheticRas()
        config = ('[L2TP]\nServer=vpn.example\nUsername=fake-user@hub\n'
                  'Password=fake-password\nPreSharedKey=fake-psk\nAuthType=MSCHAPv2\n')
        profile = SimpleNamespace(enrolled=True, protocol='softether-l2tp', office_mode=False,
            configs={'softether-l2tp': {'config': config}}, vpn_ip='10.23.45.2',
            network_cidr='10.23.45.0/24', extra_routes='')
        test = HomeRasTest(test_id, profile, platform=adapter, journal_platform=SyntheticPlatform())
        assert test.connect()['state'] == 'connected'
        raw = backend.read()
        assert raw and b'fake-password' not in raw and b'fake-psk' not in raw
        assert test.probe(lambda: 'unknown')['traffic'] == 'unknown'
        assert test.disconnect()['state'] == 'finished' and not adapter.entries
        test.release()
        backend = None
    except (OSError, RuntimeError, ValueError, TypeError, AssertionError, AttributeError):
        print('::error::HOME native synthetic journal I/O failed; no VPN tested')
        return 1
    finally:
        if backend is not None:
            # No RAS resources exist in this synthetic smoke.
            try: backend.close()
            except OSError: pass
    print('::notice::HOME native journal file read/write/flush with synthetic data succeeded; no VPN or SYSTEM ACL tested')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
