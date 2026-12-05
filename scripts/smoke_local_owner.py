"""Verify GUI and CLI entry points hold the cross-process lock (CI only)."""
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'client'))
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QWidget
from cslvpn_client import cli
from cslvpn_client.core_lease import WindowsCoreLease
from cslvpn_client.service_presence import service_registered
from cslvpn_client.ui import window as ui

assert not service_registered()
sys.argv = [sys.argv[0]]
def child_blocked():
    result = subprocess.run([sys.executable, str(ROOT / 'scripts' / 'smoke_core_lease.py'), '--blocked'],
                            capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr.decode(errors='replace')

class FakeWindow(QWidget):
    def __init__(self, **_kwargs):
        super().__init__()
        self.tray = None

ui.MainWindow = FakeWindow
app = QApplication([])
result = {'done': False, 'error': None}
deadline = time.monotonic() + 10
def check():
    wins = [w for w in app.topLevelWidgets() if isinstance(w, FakeWindow)]
    if wins:
        try:
            child_blocked()
            result['done'] = True
        except BaseException as exc:
            result['error'] = exc
        wins[0].close()
        app.quit()
    elif time.monotonic() >= deadline:
        app.quit()
    else:
        QTimer.singleShot(50, check)
QTimer.singleShot(0, check)
try:
    ui.run()
except SystemExit as exc:
    assert exc.code == 0
if result['error']: raise result['error']
assert result['done'], 'local GUI not launched'
with WindowsCoreLease():
    pass  # GUI released the mutex

def local_cli(_args):
    child_blocked()
    return 0
cli._run_local = local_cli
assert cli.main(['status']) == 0
with WindowsCoreLease():
    pass  # CLI released the mutex
print('GUI and CLI each hold and release core owner mutex: OK')
