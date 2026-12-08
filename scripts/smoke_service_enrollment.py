"""CI only: register through service-only GUI and SYSTEM pipe against loopback."""
import os
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_pipe import service_enrollment_recovery, query_application_snapshot

if '--check' not in sys.argv:
    assert service_enrollment_recovery() == {'state': 'clear'}
    os.environ['QT_QPA_PLATFORM'] = 'offscreen'
    from PySide6.QtWidgets import QApplication
    from cslvpn_client import core
    def forbidden(*_args, **_kwargs):
        raise AssertionError('service GUI attempted to create a local core')
    core.ClientCore.__init__ = forbidden
    from cslvpn_client.ui.service_window import ServiceWindow
    app = QApplication([])
    window = ServiceWindow()
    window.show()
    def wait_for(predicate, message):
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            app.processEvents()
            if predicate(): return
            time.sleep(.05)
        raise AssertionError(message + ': ' + window.status.text())
    wait_for(lambda: 'Служба доступна' in window.status.text(), 'service GUI not ready')
    assert window._enrollment_supported and window._enrollment_clear
    # Discovery was already exercised by smoke_service_core_gui.py; the fixture
    # now deliberately sends redirect errors for GET. Supply the public discovery
    # result to this GUI to exercise the registration controls over the real pipe.
    window._discovered = {'office': {'slug': 'office', 'name': 'Office', 'protocols': ['wireguard']}}
    window._discovery_completed = True
    window._fill_enrollment_networks()
    window.register_open_button.click()
    app.processEvents()
    assert window.registration_dialog.isVisible()
    assert window.enroll_button.isEnabled() and window.enroll_protocol.currentData() == 'wireguard'
    assert window.enroll_auth.currentData() == 'password'
    window.enroll_password.setText('ci-password')
    window.enroll_button.click()
    assert window.enroll_token.text() == '' and window.enroll_password.text() == ''
    wait_for(lambda: 'Сетей: 2' in window.status.text(), 'service registration did not complete')
    assert service_enrollment_recovery() == {'state': 'clear'}
    window.close()
    app.processEvents()
    # Exercise the normal Windows CLI route against the same service, with no
    # in-process core and no credentials in its output.
    import contextlib
    import io
    from cslvpn_client import cli
    output, errors = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
        rc = cli.main(['--json', 'enroll', '--network', 'cli-office', '--token', 'ci-invite', '--password', 'ci-password'])
    assert rc == 0, errors.getvalue()
    assert '10.93.0.43' in output.getvalue()
    assert all(secret not in output.getvalue() + errors.getvalue() for secret in ('ci-invite', 'ci-password', 'ci-agent-secret', 'ci-private-secret'))
    # Simulated HTTP error could still mean the server created a member; it is
    # never retried or reset automatically, including after a service restart.
    output, errors = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
        rc = cli.main(['--json', 'enroll', '--network', 'uncertain', '--token', 'ci-invite', '--password', 'ci-password'])
    assert rc == 2 and 'Не повторяйте' in errors.getvalue()
    assert 'fixture-response-must-not-leak' not in errors.getvalue()
    assert service_enrollment_recovery() == {'state': 'recovery_required', 'network': 'uncertain'}
    output, errors = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
        rc = cli.main(['enroll', '--network', 'uncertain', '--token', 'ci-invite'])
    assert rc == 2 and 'заблокирован' in errors.getvalue()
else:
    assert service_enrollment_recovery() == {'state': 'recovery_required', 'network': 'uncertain'}
    os.environ['QT_QPA_PLATFORM'] = 'offscreen'
    from PySide6.QtWidgets import QApplication
    from cslvpn_client import core
    def forbidden(*_args, **_kwargs): raise AssertionError('local core opened')
    core.ClientCore.__init__ = forbidden
    from cslvpn_client.ui.service_window import ServiceWindow
    app = QApplication([])
    window = ServiceWindow()
    window.show()
    deadline = time.monotonic() + 30
    while 'Служба доступна' not in window.status.text():
        app.processEvents()
        assert time.monotonic() < deadline, 'GUI recovery state unavailable'
        time.sleep(.05)
    assert not window.enroll_button.isEnabled() and not window.enroll_reconcile.isEnabled()
    assert 'неизвестен' in window.enroll_notice.text()
    window.close()
    app.processEvents()
snapshot = query_application_snapshot()
assert snapshot['total_networks'] == 3
network = next(item for item in snapshot['networks'] if item['slug'] == 'office')
assert network['enrolled'] is True and network['vpn_ip'] == '10.93.0.42'
assert network['protocol'] == 'wireguard' and network['protocol_mask'] == 1
assert all(secret not in str(snapshot) for secret in ('ci-agent-secret', 'ci-private-secret', 'ci-password', 'ci-invite'))
print('Service enrollment via GUI and protected profile:', 'after restart' if '--check' in sys.argv else 'OK')
