"""Offscreen CI smoke for service GUI controls, with a fake service API."""
import os
import sys
from pathlib import Path
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from PySide6.QtWidgets import QApplication
from cslvpn_client import core

def forbidden(*_args, **_kwargs): raise AssertionError('local core opened')
core.ClientCore.__init__ = forbidden
from cslvpn_client.ui import service_window as ui
state = {'state': 'idle', 'desired': False}
commands = []
ui.query_status = lambda: {'capabilities': ['status', 'app_snapshot', 'get_app_settings', 'get_server', 'set_tunnel_desired']}
ui.query_application_snapshot = lambda: {'networks': [{'slug': 'office', 'name': 'Office',
    'enrolled': True, 'auto_connect': True, 'auto_connect_editable': True,
    'protocol': 'wireguard', 'protocol_mask': 1, 'vpn_ip': '10.93.0.4',
    'network_cidr': '10.93.0.0/24', 'office_mode': False, 'office_host': '10.254.100.252',
    'tunnel': dict(state)}], 'total_networks': 1, 'truncated': False, 'auto_connect': True}
ui.get_service_app_settings = lambda: {'auto_connect': True, 'auto_reconnect': True}
ui.get_service_server = lambda: 'https://example.test'
def set_tunnel(slug, desired):
    commands.append((slug, desired))
    state.update(state='connecting' if desired else 'disconnecting', desired=desired)
    return dict(state)
ui.set_service_tunnel_desired = set_tunnel
ui.run_async = lambda function, *args, on_done, invoker, on_error: on_done(function(*args))
app = QApplication([])
window = ui.ServiceWindow()
window.show()
app.processEvents()
label, button = window._tunnel_controls['office']
assert button.isEnabled() and button.text() == 'Подключить'
button.click()
assert commands == [('office', True)] and button.text() == 'Отключить'
state.update(state='connected', desired=True)
window._poll_tunnel_status()
assert 'handshake не проверен' in label.text()
window.diagnostic_button.click()
report = app.clipboard().text()
assert 'туннель запущен' in report and 'handshake и прохождение трафика: не проверены' in report
assert '10.93.0.4' not in report and 'Office' not in report
original_snapshot = ui.query_application_snapshot
def unavailable(): raise RuntimeError('secret-token')
ui.query_application_snapshot = unavailable
window.diagnostic_button.click()
report = app.clipboard().text()
assert 'недоступна или отказала' in report and 'secret-token' not in report
ui.query_application_snapshot = original_snapshot
button.click()
assert commands == [('office', True), ('office', False)]
window.close()
app.processEvents()
print('Service tunnel GUI control with simulated driver: OK')
