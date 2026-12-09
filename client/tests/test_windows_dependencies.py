"""Pinned dependency handling with synthetic files; no installer is executed."""
import hashlib
import io
import json
import subprocess
from pathlib import Path

import pytest

from cslvpn_client import windows_dependencies as deps

ROOT = Path(__file__).resolve().parents[2]


def test_manifest_and_runtime_downloads_match_pinned_official_files():
    manifest = json.loads((ROOT / 'packaging/windows/deps.json').read_text(encoding='utf-8'))['dependencies']
    assert (manifest['WireGuard']['url'], manifest['WireGuard']['sha256']) == (deps.WIREGUARD_URL, deps.WIREGUARD_SHA256)
    assert (manifest['SoftEther VPN Client']['url'], manifest['SoftEther VPN Client']['sha256']) == (deps.SOFTETHER_URL, deps.SOFTETHER_SHA256)
    assert deps.WIREGUARD_SHA256 == '76fcec042c5989c5b816cd32eaed1e5b1c3b998a4b1c9eca55f299e3314ef7e4'
    assert deps.SOFTETHER_SHA256 == 'ab006331f1f646bc319585088239d55bc54ecde5c269009268e9598307da7a44'


def test_verified_download_uses_exclusive_file_and_preserves_collision(tmp_path, monkeypatch):
    data = b'fake-installer'
    monkeypatch.setitem(deps._INSTALLERS, 'test', ('https://example.test/file', hashlib.sha256(data).hexdigest(), 'setup.exe'))
    def opener(url, timeout):
        assert url == 'https://example.test/file' and timeout == 30
        return io.BytesIO(data)
    result = deps.download_installer('test', tmp_path, _open=opener)
    assert result.read_bytes() == data
    with pytest.raises(FileExistsError): deps.download_installer('test', tmp_path, _open=opener)
    assert result.read_bytes() == data


@pytest.mark.parametrize('failure', ['hash', 'empty', 'too-large', 'network'])
def test_failed_download_removes_only_its_unverified_file(tmp_path, monkeypatch, failure):
    monkeypatch.setitem(deps._INSTALLERS, 'test', ('https://example.test/file', hashlib.sha256(b'right').hexdigest(), 'setup.exe'))
    if failure == 'too-large': monkeypatch.setattr(deps, '_MAX_BYTES', 2)
    def opener(_url, timeout):
        if failure == 'network': raise OSError('offline')
        return io.BytesIO(b'' if failure == 'empty' else b'wrong')
    with pytest.raises((ValueError, OSError)): deps.download_installer('test', tmp_path, _open=opener)
    assert not (tmp_path / 'setup.exe').exists()


def test_unknown_installer_rejected_before_any_download(tmp_path):
    with pytest.raises(ValueError): deps.download_installer('unexpected', tmp_path, _open=lambda *_a, **_k: pytest.fail('network'))


def test_gui_does_not_run_unverified_file_or_report_unconfirmed_install(monkeypatch):
    from cslvpn_client.ui import dialogs
    results, calls = [], []
    def immediate(fn, *args, invoker, on_done, on_error):
        try: on_done(fn(*args))
        except Exception as exc: on_error(exc)
    monkeypatch.setattr(dialogs, 'run_async', immediate)
    def bad(*_args): raise ValueError('SHA-256 mismatch')
    monkeypatch.setattr(dialogs, 'download_installer', bad)
    monkeypatch.setattr(dialogs.subprocess, 'run', lambda *_a, **_k: calls.append(1))
    dialogs.install_wireguard(None, results.append)
    assert isinstance(results.pop(), ValueError) and not calls

    def verified(_kind, directory):
        path = directory / 'synthetic.exe'; path.write_bytes(b'fake'); return path
    monkeypatch.setattr(dialogs, 'download_installer', verified)
    monkeypatch.setattr(dialogs, 'wireguard_exe', lambda: None)
    dialogs.install_wireguard(None, results.append)
    assert isinstance(results.pop(), RuntimeError) and calls == [1]
    def failed_installer(*args, **kwargs): raise subprocess.CalledProcessError(1, 'synthetic')
    monkeypatch.setattr(dialogs.subprocess, 'run', failed_installer)
    dialogs.install_softether(None, results.append)
    assert isinstance(results.pop(), subprocess.CalledProcessError)


def test_release_requires_verified_dependencies_and_windows_smoke():
    workflow = (ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8')
    assert '-RequireDeps' in workflow
    assert 'scripts/smoke-windows-deps.ps1' in workflow
