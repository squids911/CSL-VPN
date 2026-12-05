"""Offscreen UI check: local read-only service view never creates a core."""
import os
import sys
from pathlib import Path
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from PySide6.QtWidgets import QApplication
from cslvpn_client import core

def forbidden(*_args, **_kwargs): raise AssertionError('local core or privileged RPC accessed')
core.ClientCore.__init__ = forbidden
from cslvpn_client.ui import service_window as ui
ui.query_status = lambda: {'capabilities': ['status', 'app_snapshot']}
ui.query_application_snapshot = lambda: {'networks': [{'slug': 'office', 'name': 'Office',
    'enrolled': True, 'auto_connect': True, 'auto_connect_editable': True,
    'protocol': 'wireguard', 'protocol_mask': 1, 'vpn_ip': '10.93.0.4',
    'network_cidr': '10.93.0.0/24', 'office_mode': False, 'office_host': '10.254.100.252'}],
    'total_networks': 1, 'truncated': False, 'auto_connect': True}
ui.get_service_app_settings = ui.get_service_server = ui.service_enrollment_recovery = forbidden
ui.run_async = lambda function, *args, on_done, invoker, on_error: on_done(function(*args))
app = QApplication([])
window = ui.ServiceWindow()
window.show()
app.processEvents()
assert 'только просмотр' in window.status.text()
assert not window.save_button.isEnabled() and window.refresh_button.isEnabled()
assert not window.enroll_button.isEnabled() and not window.server_button.isEnabled()
assert not window._network_controls['office'][0].isEnabled()
assert not window._protocol_controls['office'][0].isEnabled()
assert not window._office_controls['office'][0].isEnabled()
window.close()
app.processEvents()
print('Read-only service GUI is usable without local core or privileged RPC: OK')
