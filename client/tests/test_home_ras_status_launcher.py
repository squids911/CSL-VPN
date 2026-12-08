"""Exercise separate launcher with fake dispatch; never register a service."""
import importlib.util
from pathlib import Path

path = Path(__file__).resolve().parents[2] / 'packaging' / 'windows' / 'home_ras_status_launcher.py'
spec = importlib.util.spec_from_file_location('home_ras_status_launcher', path)
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


def test_launcher_requires_one_identity(monkeypatch):
    seen = []
    monkeypatch.setattr(launcher, 'run_status_service', lambda test_id: seen.append(test_id) or 0)
    assert launcher.main([]) == 2
    assert launcher.main(['a', 'b']) == 2
    assert seen == []
    assert launcher.main(['0' * 32]) == 0
    assert seen == ['0' * 32]


def test_launcher_suppresses_exception_details(monkeypatch, capsys):
    def failed(*_args): raise ValueError('fake-private-value')
    monkeypatch.setattr(launcher, 'run_status_service', failed)
    assert launcher.main(['invalid']) == 1
    output = capsys.readouterr()
    assert not output.out and not output.err
