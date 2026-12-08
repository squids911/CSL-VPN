"""Disposable temporary files only; exercises an inactive capture prototype.

No real profile, registry, VPN service or privileged migration is touched.
"""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_app import MAX_STATE_BYTES
from cslvpn_client.service_legacy_capture_windows import capture_legacy_bytes

if sys.platform != 'win32':
    raise SystemExit('Windows only')

with tempfile.TemporaryDirectory(prefix='csl-capture-ci-') as root:
    root = Path(root)
    folder = root / 'legacy'
    folder.mkdir()
    source = folder / 'client.json'
    fixture = b'{"server":"https://example.test"}'
    source.write_bytes(fixture)
    with capture_legacy_bytes(folder) as raw:
        assert raw == fixture
        # A new writer and rename must not be allowed while handles are held.
        try:
            with source.open('wb'):
                raise AssertionError('write unexpectedly allowed during capture')
        except PermissionError:
            pass
        try:
            source.rename(folder / 'replaced.json')
            raise AssertionError('file rename unexpectedly allowed during capture')
        except PermissionError:
            pass
        try:
            folder.rename(root / 'renamed')
            raise AssertionError('directory rename unexpectedly allowed during capture')
        except PermissionError:
            pass
    assert source.read_bytes() == fixture
    # The locks must be released even when the consumer fails.
    try:
        with capture_legacy_bytes(folder):
            raise RuntimeError('test consumer failure')
    except RuntimeError:
        pass
    source.rename(folder / 'old.json')
    (folder / 'old.json').rename(source)
    # Multi-link objects could be modified through another path, so refuse.
    alias = root / 'alias.json'
    os.link(source, alias)
    try:
        with capture_legacy_bytes(folder):
            raise AssertionError('hard link unexpectedly allowed')
    except PermissionError:
        pass
    alias.unlink()
    # A reparse-point file must not be followed. Some runners lack the Windows
    # symlink privilege; record a skip rather than claiming the check passed.
    source.unlink()
    target = root / 'symlink-target.json'
    target.write_bytes(fixture)
    try:
        os.symlink(target, source)
    except OSError:
        print('CI symlink creation unavailable; reparse test skipped')
    else:
        try:
            with capture_legacy_bytes(folder):
                raise AssertionError('reparse file unexpectedly allowed')
        except OSError:
            pass
        source.unlink()
    source.write_bytes(fixture)
    # Existing writer is incompatible with the no-write-sharing capture.
    with source.open('r+b'):
        try:
            with capture_legacy_bytes(folder):
                raise AssertionError('existing writer unexpectedly allowed')
        except OSError:
            pass
    source.write_bytes(b'x' * (MAX_STATE_BYTES + 1))
    try:
        with capture_legacy_bytes(folder):
            raise AssertionError('oversize file unexpectedly allowed')
    except ValueError:
        pass
    assert source.stat().st_size == MAX_STATE_BYTES + 1
print('Legacy capture prototype: Windows locks, hard link, bounds and cleanup OK (not provenance)')
