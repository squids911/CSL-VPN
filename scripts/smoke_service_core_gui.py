"""CI-only service-backed GUI: no local core or profile access."""
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
from PySide6.QtWidgets import QApplication
from cslvpn_client import core
from cslvpn_client.service_pipe import get_service_app_settings, set_service_app_settings, query_status

# Any accidental fallback to an in-process core must fail this smoke test.
def forbidden(*_args, **_kwargs):
    raise AssertionError('service-only GUI attempted to create a local core')
core.ClientCore.__init__ = forbidden
from cslvpn_client.ui.service_window import ServiceWindow

app = QApplication([])
window = ServiceWindow()
window.show()
def wait_for(predicate, message):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(message + ': ' + window.status.text())

if '--unavailable' in sys.argv:
    wait_for(lambda: 'недоступна' in window.status.text(), 'no service failure shown')
    assert not window.save_button.isEnabled() and not window.auto_connect.isEnabled()
else:
    wait_for(lambda: 'Служба доступна' in window.status.text(), 'no service view')
    assert 'Сетей: 1' in window.status.text()
    settings = get_service_app_settings()
    if '--restarted' in sys.argv:
        assert settings == {'auto_connect': False, 'auto_reconnect': False}
        assert not window.auto_connect.isChecked() and not window.auto_reconnect.isChecked()
    else:
        assert settings == {'auto_connect': True, 'auto_reconnect': True}
        # Another client changes one setting while the window is open. Saving
        # our different setting must preserve that change.
        set_service_app_settings({'auto_reconnect': False})
        window.auto_connect.setChecked(False)
        window.save()
        wait_for(lambda: 'сохранены' in window.status.text(), 'save did not complete')
        assert get_service_app_settings() == {'auto_connect': False, 'auto_reconnect': False}
        assert not window.auto_reconnect.isChecked()
    assert query_status()['service'] == 'running'
window.close()
app.processEvents()
if '--unavailable' not in sys.argv:
    assert query_status()['service'] == 'running'
print('Service-only GUI, no local core:', 'unavailable' if '--unavailable' in sys.argv else 'OK')
