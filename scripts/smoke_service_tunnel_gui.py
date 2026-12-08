"""Offscreen CI smoke for service GUI controls, with a fake service API."""
import os
import sys
import tempfile
from pathlib import Path
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from PySide6.QtWidgets import QApplication
from cslvpn_client import core

def forbidden(*_args, **_kwargs): raise AssertionError('local core opened')
core.ClientCore.__init__ = forbidden
from cslvpn_client.ui import service_window as ui
state = {'state': 'idle', 'desired': False}
network_auto = [True]
commands = []
ui.query_status = lambda: {'capabilities': ['status', 'app_snapshot', 'get_app_settings', 'get_server', 'set_tunnel_desired']}
ui.query_application_snapshot = lambda: {'networks': [{'slug': 'office', 'name': 'Office',
    'enrolled': True, 'auto_connect': network_auto[0], 'auto_connect_editable': True,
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

# An existing network cannot be enrolled twice; clearly explain the disabled
# registration button. This fake-service test never performs enrollment.
assert 'Обновить список сетей' in window.enroll_selection_hint.text()
window._enrollment_supported = window._enrollment_clear = True
window._discovery_completed = True
window._discovered = {'office': {'name': 'Office', 'protocols': ['wireguard']}}
window._fill_enrollment_networks()
assert window.enroll_network.count() == 0 and not window.enroll_button.isEnabled()
assert 'уже есть на устройстве' in window.enroll_selection_hint.text()
window._discovered['other'] = {'name': 'Other', 'protocols': []}
window._fill_enrollment_networks()
assert window.enroll_network.count() == 1 and not window.enroll_button.isEnabled()
assert 'нет протоколов' in window.enroll_selection_hint.text()
window._discovered['other']['protocols'] = ['wireguard']
window._fill_enrollment_networks()
assert window.enroll_button.isEnabled() and not window.enroll_selection_hint.text()
window._enrollment_supported = window._enrollment_clear = False
window._discovered.clear()
window._discovery_completed = False
window._fill_enrollment_networks()

# Network-specific Apply persists in the fake service and survives refresh;
# this does not test Windows registry or VPN startup.
def save_network(slug, enabled):
    assert slug == 'office'
    network_auto[0] = enabled
    return enabled
ui.set_service_network_auto_connect = save_network
for expected in (False, True):
    checkbox, apply = window._network_controls['office']
    checkbox.setChecked(expected)
    apply.click()
    assert 'сохранена службой' in window.status.text()
    window.refresh()
    assert window._network_controls['office'][0].isChecked() is expected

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
checks = []
def check_resource(host, port):
    checks.append((host, port))
    return 'open'
ui.check_tcp_resource = check_resource
window.resource_host.setText('10.93.0.1')
window.resource_port.setText('445')
window.resource_button.click()
assert checks == [('10.93.0.1', '445')]
assert 'Маршрут через VPN' in window.resource_result.text()
with tempfile.TemporaryDirectory() as folder:
    path = str(Path(folder) / 'prefs.json')
    ui.QFileDialog.getSaveFileName = lambda *args: (path, '')
    ui.QFileDialog.getOpenFileName = lambda *args: (path, '')
    window.auto_connect.setChecked(False)
    window.auto_reconnect.setChecked(True)
    window.export_settings_button.click()
    raw = Path(path).read_bytes()
    assert b'agent_token' not in raw and b'office' not in raw
    window.auto_connect.setChecked(True)
    window.auto_reconnect.setChecked(False)
    window.import_settings_button.click()
    assert not window.auto_connect.isChecked() and window.auto_reconnect.isChecked()
    assert 'Нажмите «Сохранить»' in window.status.text()
    assert commands == [('office', True)]  # Import never controls the tunnel.
original_snapshot = ui.query_application_snapshot
def unavailable(): raise RuntimeError('secret-token')
ui.query_application_snapshot = unavailable
window.diagnostic_button.click()
report = app.clipboard().text()
assert 'недоступна или отказала' in report and 'secret-token' not in report
ui.query_application_snapshot = original_snapshot
button.click()
assert commands == [('office', True), ('office', False)]

# Simulate the platform tray: no real desktop, VPN, or Windows notifications.
class FakeTray:
    def __init__(self): self.tips, self.messages, self.hidden = [], [], False
    def setIcon(self, icon): pass
    def setToolTip(self, text): self.tips.append(text)
    def showMessage(self, *args): self.messages.append(args)
    def hide(self): self.hidden = True
tray = FakeTray()
window.tray = tray
window._apply_snapshot_preferences({'preferences': {'notifications': True, 'minimize_to_tray': True}})
window._enable(True)
saved_preferences = []
def save_preferences(changes):
    saved_preferences.append(changes)
    return {'notifications': changes.get('notifications', True), 'minimize_to_tray': True}
ui.set_service_preferences = save_preferences
window.notifications.setChecked(False)
window.preferences_button.click()
assert saved_preferences == [{'notifications': False}] and window._preferences['notifications'] is False
window.notifications.setChecked(True)
window.preferences_button.click()
assert saved_preferences[-1] == {'notifications': True} and window._preferences['notifications'] is True
window._update_tray(original_snapshot())
assert 'не проверен' in tray.tips[-1] or 'отключение' in tray.tips[-1]
state.update(state='connected', desired=True)
window._update_tray(original_snapshot())
assert 'handshake не проверен' in tray.tips[-1]
state.update(state='retrying', desired=True)
window._update_tray(original_snapshot())
assert len(tray.messages) == 1
window._update_tray(original_snapshot())
assert len(tray.messages) == 1
state.update(state='connected', desired=True)
window._update_tray(original_snapshot())
window._last_notification = None
window._preferences['notifications'] = False
state.update(state='error', desired=False)
window._update_tray(original_snapshot())
assert len(tray.messages) == 1  # disabled preference suppresses warnings
assert 'handshake не проверен' in window.history_view.toPlainText()
assert '10.93.0.4' not in window.history_view.toPlainText()
window.clear_history_button.click()
assert not window.history_view.toPlainText()
window.close()
assert not window._closed  # minimise to tray; service remains untouched
window._quit_from_tray()
assert window._closed and tray.hidden
assert commands == [('office', True), ('office', False)]
app.processEvents()
print('Service tunnel and tray GUI with simulated driver: OK')
