"""Exercise HOME smoke orchestration using fake Windows file APIs."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace

from test_home_ras_journal_file import Kernel

path = Path(__file__).resolve().parents[2] / 'scripts' / 'smoke_home_ras_file_windows.py'
spec = importlib.util.spec_from_file_location('home_ras_file_smoke', path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_integrated_smoke_uses_only_fake_ras_and_fake_credentials(monkeypatch, tmp_path, capsys):
    kernel = Kernel()
    files = []
    def create_file(path, *_args):
        files.append(path)
        kernel.data = bytearray()
        kernel.position = 0
        kernel.closed = False
        return 123
    kernel.CreateFileW = create_file
    monkeypatch.setattr(mod, 'os', SimpleNamespace(name='nt'))
    monkeypatch.setattr(mod, 'root', tmp_path)
    monkeypatch.setattr(mod, '_api', lambda: (kernel, None))
    monkeypatch.setattr(mod, '_io_api', lambda _k: None)
    assert mod.main() == 0
    assert len(files) == 2 and kernel.flushes == 12 and kernel.closed
    output = capsys.readouterr()
    assert 'no VPN or SYSTEM ACL tested' in output.out
    assert 'fake-password' not in output.out + output.err
