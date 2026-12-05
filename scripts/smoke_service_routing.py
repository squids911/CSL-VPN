"""Run actual GUI entry routing while SCM service exists; never create local core."""
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication
from cslvpn_client import cli, core
from cslvpn_client.settings import ClientState
from cslvpn_client.service_presence import service_registered
from cslvpn_client.ui.service_window import ServiceWindow
from cslvpn_client.ui.window import run

expected = 'Служба доступна' if '--available' in sys.argv else 'недоступна'
sys.argv = [sys.argv[0]]  # no experimental override: test default routing
assert service_registered()
def forbidden(*_args, **_kwargs):
    raise AssertionError('local core or legacy profile was opened')
core.ClientCore.__init__ = forbidden
ClientState.load = forbidden
# CLI queries the service if available and otherwise fails without a local core.
assert cli.main(['--json', 'status']) == (0 if expected.startswith('Служба') else 2)
assert cli.main(['connect']) == 2
app = QApplication([])
deadline = time.monotonic() + 15
result = {'ok': False}
def check():
    windows = [w for w in app.topLevelWidgets() if isinstance(w, ServiceWindow)]
    if windows and expected in windows[0].status.text():
        result['ok'] = True
        windows[0].close()
        app.quit()
    elif time.monotonic() >= deadline:
        app.quit()
    else:
        QTimer.singleShot(50, check)
QTimer.singleShot(0, check)
try:
    run()
except SystemExit as exc:
    assert exc.code == 0
assert result['ok'], 'GUI did not route to service-only window'
print('Registered service routes GUI/CLI without local core:', 'available' if expected.startswith('Служба') else 'unavailable')
