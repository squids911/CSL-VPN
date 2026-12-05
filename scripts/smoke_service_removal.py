"""CI only: remove a disposable, inactive profile via the real service GUI."""
import os
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_pipe import query_application_snapshot, service_enrollment_recovery

if '--check' in sys.argv:
    snap = query_application_snapshot()
    assert snap['total_networks'] == 2
    assert {n['slug'] for n in snap['networks']} == {'test', 'office'}
    assert service_enrollment_recovery() == {'state': 'recovery_required', 'network': 'uncertain'}
    print('Removed profile stays removed across service restart: OK')
    raise SystemExit(0)

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
from PySide6.QtWidgets import QApplication, QMessageBox
from cslvpn_client import core

def forbidden(*_args, **_kwargs): raise AssertionError('local core opened')
core.ClientCore.__init__ = forbidden
from cslvpn_client.ui.service_window import ServiceWindow
app = QApplication([])
window = ServiceWindow()
window.show()
def wait_for(predicate):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate(): return
        time.sleep(.05)
    raise AssertionError('Service GUI removal timed out: ' + window.status.text())

wait_for(lambda: 'Сетей: 3' in window.status.text())
assert window._remove_controls['cli-office'].isEnabled()
old = QMessageBox.question
try:
    QMessageBox.question = lambda *_args, **_kwargs: QMessageBox.StandardButton.No
    window.remove_network('cli-office')
    assert query_application_snapshot()['total_networks'] == 3
    QMessageBox.question = lambda *_args, **_kwargs: QMessageBox.StandardButton.Yes
    window.remove_network('cli-office')
    wait_for(lambda: 'Сетей: 2' in window.status.text())
finally:
    QMessageBox.question = old
    window.close()
    app.processEvents()
assert {n['slug'] for n in query_application_snapshot()['networks']} == {'test', 'office'}
assert service_enrollment_recovery() == {'state': 'recovery_required', 'network': 'uncertain'}
print('Inactive profile removal via service GUI: OK')
