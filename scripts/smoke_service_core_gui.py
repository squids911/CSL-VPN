"""CI-only service-backed GUI: no local core or profile access."""
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
from PySide6.QtWidgets import QApplication
from cslvpn_client import core
from cslvpn_client.service_pipe import (get_service_app_settings, set_service_app_settings,
                                        query_application_snapshot, query_status)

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
    assert window.server_input.text().startswith('http://127.0.0.1:')
    assert not window.server_button.isEnabled(), 'registered profile allowed to change server'
    settings = get_service_app_settings()
    assert 'test' in window._network_controls
    checkbox, _button = window._network_controls['test']
    mode, host, _office_button = window._office_controls['test']
    protocol, _protocol_button = window._protocol_controls['test']
    # WireGuard-only: в списке один протокол; удалённые протоколы недоступны.
    assert protocol.count() == 1 and protocol.findData('wireguard') == 0
    assert protocol.findData('softether-sstp') == -1 and protocol.findData('l2tp-ipsec') == -1
    network = query_application_snapshot()['networks'][0]
    assert network['network_cidr'] == '10.93.0.0/24' and network['protocol_mask'] == 1
    assert 'private-fake' not in str(network)
    if '--restarted' in sys.argv:
        assert protocol.currentData() == 'wireguard'
        assert query_application_snapshot()['networks'][0]['protocol'] == 'wireguard'
        assert mode.isChecked() and host.text() == '10.254.100.253'
        assert query_application_snapshot()['networks'][0]['office_host'] == '10.254.100.253'
        assert not checkbox.isChecked()
        assert query_application_snapshot()['networks'][0]['auto_connect'] is False
        assert settings == {'auto_connect': False, 'auto_reconnect': False}
        assert not window.auto_connect.isChecked() and not window.auto_reconnect.isChecked()
    else:
        assert settings == {'auto_connect': True, 'auto_reconnect': True}
        # CI fixture serves two valid responses (including CLI), then a failure. Neither path
        # may leak fields outside the allowlist or fall back to a local core.
        window.discover()
        wait_for(lambda: 'загружен' in window.status.text(), 'discovery success not reported')
        assert 'Office' in window.discovery_result.text()
        assert 'fixture-secret-must-not-leak' not in window.discovery_result.text()
        window.discover()
        wait_for(lambda: 'Не удалось загрузить' in window.status.text(), 'discovery failure not reported')
        assert query_status()['service'] == 'running'
        window.discover()
        wait_for(lambda: 'Не удалось загрузить' in window.status.text(), 'redirect was unexpectedly followed')
        assert 'RedirectEscaped' not in window.discovery_result.text()
        window.refresh()
        wait_for(lambda: 'Служба доступна' in window.status.text(), 'refresh after discovery error failed')
        checkbox, _button = window._network_controls['test']
        mode, host, _office_button = window._office_controls['test']
        protocol, _protocol_button = window._protocol_controls['test']
        protocol.setCurrentIndex(protocol.findData('wireguard'))
        window.save_protocol('test')
        wait_for(lambda: 'Протокол сохранён' in window.status.text(), 'protocol not saved')
        assert query_application_snapshot()['networks'][0]['protocol'] == 'wireguard'
        assert not mode.isChecked()
        mode.setChecked(True)
        host.setText('10.254.100.253')
        window.save_office('test')
        wait_for(lambda: 'Режим офиса сохранён' in window.status.text(), 'office setting not saved')
        snap = query_application_snapshot()['networks'][0]
        assert snap['office_mode'] is True and snap['office_host'] == '10.254.100.253'
        assert checkbox.isChecked()
        checkbox.setChecked(False)
        window.save_network('test')
        wait_for(lambda: 'сохранена' in window.status.text(), 'network setting not saved')
        assert query_application_snapshot()['networks'][0]['auto_connect'] is False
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
