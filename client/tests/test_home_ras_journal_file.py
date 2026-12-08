"""Exclusive file journal with fake Windows I/O; no actual Windows files."""
import ctypes as c
from pathlib import Path

import pytest

from cslvpn_client import service_home_ras_file as filemod
from cslvpn_client.service_home_ras_journal import HomeRasJournal

TEST_ID = '0123456789abcdef0123456789abcdef'
GUID = 'a57c3e29-c48a-4cdc-b371-86749d2f1b10'


class Kernel:
    def __init__(self):
        self.data = bytearray()
        self.position = 0
        self.flushes = 0
        self.closed = False
        self.fail_flush = False
        self.short_write = False
    def GetFileSizeEx(self, _handle, size):
        c.cast(size, c.POINTER(c.c_int64)).contents.value = len(self.data)
        return 1
    def SetFilePointerEx(self, _handle, position, _out, _method):
        self.position = position
        return 1
    def ReadFile(self, _handle, buffer, count, read, _overlapped):
        block = self.data[self.position:self.position + count]
        c.memmove(buffer, bytes(block), len(block))
        c.cast(read, c.POINTER(filemod.w.DWORD)).contents.value = len(block)
        self.position += len(block)
        return 1
    def WriteFile(self, _handle, buffer, count, written, _overlapped):
        n = count - 1 if self.short_write else count
        value = c.string_at(buffer, n)
        self.data[self.position:self.position + n] = value
        self.position += n
        c.cast(written, c.POINTER(filemod.w.DWORD)).contents.value = n
        return 1
    def SetEndOfFile(self, _handle):
        del self.data[self.position:]
        return 1
    def FlushFileBuffers(self, _handle):
        self.flushes += 1
        return 0 if self.fail_flush else 1
    def CloseHandle(self, _handle):
        self.closed = True
        return 1


class Platform:
    def __init__(self, backend): self.backend = backend; self.ids = []
    def create_only(self, test_id):
        self.ids.append(test_id)
        return self.backend


def test_real_journal_logic_over_fake_file_never_contains_credentials():
    k = Kernel(); backend = filemod._FileJournalBackend(k, 123)
    p = Platform(backend); holder = HomeRasJournal(TEST_ID, p)
    assert p.ids == [TEST_ID]
    journal = holder.journal
    name = journal.reserve('home-ras-test', available=lambda _: True)
    with pytest.raises(RuntimeError): holder.close()
    assert not k.closed
    journal.begin_create('home-ras-test', name)
    journal.created('home-ras-test', name, GUID)
    journal.begin_dial('home-ras-test', name)
    assert k.flushes == 4 and journal.entries()['home-ras-test']['phase'] == 'dialing'
    assert backend.read() and b'fake-password' not in backend.read()
    journal.stopped('home-ras-test', name, verified_closed=lambda *_: True)
    journal.release_if_absent('home-ras-test', name, absent=lambda *_: True)
    assert journal.entries() == {} and k.flushes == 6
    holder.close(); assert k.closed
    with pytest.raises(RuntimeError): holder.journal
    with pytest.raises(RuntimeError): backend.read()


def test_failed_flush_poisoned_journal_and_does_not_delete(monkeypatch):
    monkeypatch.setattr(c, 'get_last_error', lambda: 5, raising=False)
    k = Kernel(); backend = filemod._FileJournalBackend(k, 123)
    holder = HomeRasJournal(TEST_ID, Platform(backend))
    journal = holder.journal
    name = journal.reserve('home-ras-test', available=lambda _: True)
    k.fail_flush = True
    with pytest.raises(OSError): journal.begin_create('home-ras-test', name)
    with pytest.raises(RuntimeError): journal.entries()
    assert k.data and not k.closed
    with pytest.raises(RuntimeError): holder.close()
    assert k.data and not k.closed  # unknown outcome retains ownership and handle


def test_short_write_and_corrupt_journal_are_not_success(monkeypatch):
    monkeypatch.setattr(c, 'get_last_error', lambda: 5, raising=False)
    k = Kernel(); backend = filemod._FileJournalBackend(k, 123)
    holder = HomeRasJournal(TEST_ID, Platform(backend))
    journal = holder.journal
    k.short_write = True
    with pytest.raises(OSError): journal.reserve('home-ras-test', available=lambda _: True)
    with pytest.raises(RuntimeError): journal.entries()
    with pytest.raises(ValueError): backend.read()


def test_existing_content_and_invalid_identity_fail_closed():
    class OldBackend:
        closed = False
        def read(self): return b'not-empty'
        def close(self): self.closed = True
    old = OldBackend(); p = Platform(old)
    with pytest.raises(RuntimeError): HomeRasJournal(TEST_ID, p)
    assert old.closed
    for bad in (None, '', '../x', 'A' * 32):
        with pytest.raises(ValueError): HomeRasJournal(bad, p)
    assert p.ids == [TEST_ID]


def test_journal_changed_during_reservation_is_not_accepted():
    from cslvpn_client.service_ras_journal import _encode
    class Changing:
        closed = False
        reads = 0
        def read(self):
            self.reads += 1
            if self.reads == 1: return None
            return _encode({'foreign': {'name': 'cslv-' + '1' * 20, 'phase': 'reserved', 'guid': None}})
        def close(self): self.closed = True
    backend = Changing()
    with pytest.raises(RuntimeError): HomeRasJournal(TEST_ID, Platform(backend))
    assert backend.closed


def test_file_and_directory_creation_are_exclusive_and_paths_are_derived(monkeypatch):
    seen = []
    k = Kernel()
    k.LocalFree = lambda *_: None
    def create_dir(path, _attrs): seen.append(('dir', path)); return 1
    def create_file(path, access, share, _attrs, disposition, flags, _template):
        seen.append(('file', path, access, share, disposition, flags)); return 123
    k.CreateDirectoryW = create_dir
    k.CreateFileW = create_file
    monkeypatch.setattr(filemod, '_api', lambda: (k, object()))
    monkeypatch.setattr(filemod, '_io_api', lambda _k: None)
    monkeypatch.setattr(filemod, '_descriptor', lambda *_: 1)
    monkeypatch.setattr(filemod, '_system_profile', lambda _k: Path('/trusted/systemprofile'))
    monkeypatch.setattr(filemod, '_safe_object', lambda path, **kw: seen.append(('check', str(path), kw['directory'])))
    backend = filemod.WindowsHomeRasFilePlatform().create_only(TEST_ID)
    assert backend.read() is None
    root = Path('/trusted/systemprofile') / 'CSL-VPN-Home-RAS' / TEST_ID
    assert ('dir', str(root)) in seen
    item = next(v for v in seen if v[0] == 'file')
    assert item[1] == str(root / 'ownership.bin')
    assert item[3] == 1 and item[4] == 1 and item[5] & 0x00200000
    backend.close()


def test_existing_test_directory_is_never_reused(monkeypatch):
    k = Kernel(); k.LocalFree = lambda *_: None
    k.CreateDirectoryW = lambda *_: 0
    monkeypatch.setattr(c, 'get_last_error', lambda: 183, raising=False)
    monkeypatch.setattr(filemod, '_descriptor', lambda *_: 1)
    monkeypatch.setattr(filemod, '_safe_object', lambda *_args, **_kwargs: pytest.fail('must refuse before opening existing test directory'))
    with pytest.raises(OSError): filemod._new_directory(k, object(), Path('existing'), may_exist=False)


def test_failed_file_close_stays_uncertain_and_never_retries_handle(monkeypatch):
    monkeypatch.setattr(c, 'get_last_error', lambda: 6, raising=False)
    k = Kernel()
    calls = []
    k.CloseHandle = lambda handle: calls.append(handle) or 0
    backend = filemod._FileJournalBackend(k, 123)
    holder = HomeRasJournal(TEST_ID, Platform(backend))
    with pytest.raises(OSError):
        holder.close()
    assert calls == [123]
    with pytest.raises(RuntimeError, match='uncertain'):
        holder.close()
    with pytest.raises(RuntimeError):
        holder.journal
    with pytest.raises(RuntimeError):
        backend.read()
    with pytest.raises(RuntimeError, match='uncertain'):
        backend.close()
    assert calls == [123]


def test_holder_never_reports_success_after_unknown_backend_close():
    class FailedBackend:
        calls = 0
        def read(self): return None
        def close(self):
            self.calls += 1
            raise OSError('unknown close outcome')
    backend = FailedBackend()
    holder = HomeRasJournal(TEST_ID, Platform(backend))
    with pytest.raises(OSError):
        holder.close()
    with pytest.raises(RuntimeError, match='uncertain'):
        holder.close()
    assert backend.calls == 1
