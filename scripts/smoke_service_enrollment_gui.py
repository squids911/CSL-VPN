"""Offscreen registration dialog smoke, entirely simulated; no real enrollment."""
import os
import sys
from pathlib import Path

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from PySide6.QtWidgets import QApplication
from cslvpn_client import core


def forbidden(*args, **kwargs):
    raise AssertionError('local core or real network used')

core.ClientCore.__init__ = forbidden
from cslvpn_client.ui import service_window as ui

CAPABILITIES = ['status', 'app_snapshot', 'get_app_settings', 'get_server', 'start_enrollment',
                'enrollment_status', 'enrollment_recovery', 'acknowledge_saved_enrollment']
state = {'networks': [], 'recovery': 'clear', 'outcome': 'complete'}
calls = []
ui.query_status = lambda: {'capabilities': CAPABILITIES}
ui.query_application_snapshot = lambda: {'networks': list(state['networks']),
    'total_networks': len(state['networks']), 'truncated': False, 'auto_connect': True}
ui.get_service_app_settings = lambda: {'auto_connect': True, 'auto_reconnect': True}
ui.get_service_server = lambda: 'https://example.test'
ui.service_enrollment_recovery = lambda: {'state': state['recovery']}
ui.start_service_discovery = lambda: 'fake-discovery'
ui.service_discovery_status = lambda job: {'state': 'complete', 'result': {'networks': [
    {'slug': 'test', 'name': 'Test', 'cidr': '10.93.0.0/24', 'protocols': ['wireguard']}],
    'truncated': False}}


def enrollment(slug, protocol, token, email, password):
    calls.append((slug, protocol, token, email, password))
    if state['outcome'] == 'complete':
        state['networks'] = [{'slug': 'test', 'name': 'Test', 'enrolled': True,
            'auto_connect': True, 'auto_connect_editable': True, 'protocol': 'wireguard',
            'protocol_mask': 1, 'vpn_ip': '10.93.0.2', 'network_cidr': '10.93.0.0/24',
            'office_mode': False, 'office_host': '10.254.100.252'}]
    else:
        state['recovery'] = 'recovery_required'
    return 'fake-enrollment'

ui.start_service_enrollment = enrollment
ui.service_enrollment_status = lambda job: {'state': 'complete', 'result': {'outcome': state['outcome']}}


def sync(function, *args, on_done, invoker, on_error):
    try:
        result = function(*args)
    except Exception as exc:
        on_error(exc)
    else:
        on_done(result)

ui.run_async = sync
app = QApplication([])
window = ui.ServiceWindow()
window.show()
app.processEvents()
# Unsaved text is not the server used by the service.
window.server_input.setText('https://unsaved.example.test')
window.register_open_button.click()
app.processEvents()
assert window.registration_dialog.isVisible()
assert window.enroll_server.text() == 'Сервер: https://example.test'
assert window.enroll_network.currentData() == 'test'
assert window.enroll_protocol.currentData() == 'wireguard'
assert window.enroll_auth.currentData() == 'password'
assert window.enroll_password.isVisible() and not window.enroll_token.isVisible()
assert not window.enroll_email.isVisible()
# Failed refresh must invalidate stale choices rather than enroll from them.
previous_discovery = ui.start_service_discovery
def failed_discovery():
    raise RuntimeError('fake-secret-error')
ui.start_service_discovery = failed_discovery
window.discover_button.click()
assert window.enroll_network.count() == 0 and not window.enroll_button.isEnabled()
assert 'не удалось' in window.enroll_selection_hint.text().lower()
assert 'fake-secret-error' not in window.enroll_selection_hint.text()
ui.start_service_discovery = previous_discovery
previous_status = ui.service_discovery_status
ui.service_discovery_status = lambda job: {'state': 'complete', 'result': None}
window.discover_button.click()
assert window.enroll_network.count() == 0 and not window.enroll_button.isEnabled()
assert 'не удалось' in window.enroll_selection_hint.text().lower()
ui.service_discovery_status = previous_status
window.discover_button.click()
assert window.enroll_network.currentData() == 'test'
window.enroll_button.click()
assert not calls and 'Введите пароль' in window.enroll_notice.text()
# Switching authentication removes the old secret and never sends both fields.
window.enroll_password.setText('fake-password-one')
window.enroll_auth.setCurrentIndex(window.enroll_auth.findData('token'))
assert window.enroll_password.text() == '' and window.enroll_token.isVisible()
window.enroll_token.setText('fake-invite')
window.enroll_auth.setCurrentIndex(window.enroll_auth.findData('password'))
assert window.enroll_token.text() == ''
window.enroll_email_option.setChecked(True)
window.enroll_email.setText('fake@example.test')
window.enroll_email_option.setChecked(False)
assert window.enroll_email.text() == '' and not window.enroll_email.isVisible()
window.enroll_password.setText('fake-password-two')
window.enroll_button.click()
assert calls == [('test', 'wireguard', '', '', 'fake-password-two')]
assert window.enroll_password.text() == '' and window.enroll_token.text() == ''
assert 'зарегистрировано' in window.enroll_notice.text().lower()
assert not window.enroll_button.isEnabled()  # Already in the saved profile.
window.enroll_close_button.click()
assert not window.registration_dialog.isVisible()
window.close()

# A request with an unknown result never enables a blind second registration.
state.update(networks=[], recovery='clear', outcome='recovery_required')
window = ui.ServiceWindow()
window.show()
app.processEvents()
window.register_open_button.click()
window.enroll_auth.setCurrentIndex(window.enroll_auth.findData('none'))
window.enroll_button.click()
assert len(calls) == 2
assert not window.enroll_button.isEnabled()
assert 'Возможно' in window.enroll_notice.text()
window.enroll_button.click()
assert len(calls) == 2
window.refresh()
assert not window.enroll_button.isEnabled()
assert 'неизвестен' in window.enroll_notice.text()
window.enroll_close_button.click()
window.close()
app.processEvents()
print('Registration dialog with fake service: OK (no VPN or real enrollment)')
