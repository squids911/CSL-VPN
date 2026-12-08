"""Windows CI: real SCM/pipe/GUI/CLI; simulated driver, no VPN changes."""
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'client'))
from cslvpn_client.service_pipe import (query_status, query_application_snapshot,
                                        set_service_tunnel_desired, set_service_network_auto_connect)


def wait_for(predicate):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            result = predicate()
            if result: return result
        except OSError:
            pass
        time.sleep(.05)
    raise AssertionError('simulated service tunnel state timed out')


def status():
    snap = query_application_snapshot()
    assert snap['total_networks'] == 1
    return snap['networks'][0]['tunnel']

assert 'set_tunnel_desired' in query_status()['capabilities']
if '--restart' in sys.argv:
    wait_for(lambda: status() == {'state': 'idle', 'desired': False})
    print('Simulated network with auto-connect disabled stayed idle after service restart: OK')
    raise SystemExit(0)

wait_for(lambda: status() == {'state': 'connected', 'desired': True})
# An actual standard local account can observe status but cannot manage it.
import ctypes as c
from ctypes import wintypes as w
advapi, kernel = c.WinDLL('advapi32', use_last_error=True), c.WinDLL('kernel32', use_last_error=True)
advapi.LogonUserW.argtypes = [w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, w.DWORD, w.DWORD, c.POINTER(w.HANDLE)]
advapi.LogonUserW.restype = w.BOOL
advapi.ImpersonateLoggedOnUser.argtypes = [w.HANDLE]
advapi.ImpersonateLoggedOnUser.restype = w.BOOL
advapi.RevertToSelf.restype = w.BOOL
kernel.CloseHandle.argtypes = [w.HANDLE]
token = w.HANDLE()
if not advapi.LogonUserW(os.environ['CSLVPN_CI_USER'], '.', os.environ['CSLVPN_CI_PASSWORD'], 2, 0, c.byref(token)):
    raise OSError(c.get_last_error(), 'CI standard-account login')
try:
    if not advapi.ImpersonateLoggedOnUser(token):
        raise OSError(c.get_last_error(), 'CI impersonation')
    try:
        assert query_status()['capabilities'] == ['status', 'app_snapshot']
        assert status() == {'state': 'connected', 'desired': True}
        try:
            set_service_tunnel_desired('test', False)
        except ValueError:
            pass
        else:
            raise AssertionError('Standard user changed tunnel state')
    finally:
        if not advapi.RevertToSelf():
            raise OSError(c.get_last_error(), 'CI revert')
finally:
    kernel.CloseHandle(token)
assert status() == {'state': 'connected', 'desired': True}
# Diagnose the service command independently of CLI translation.
assert set_service_tunnel_desired('test', False)['desired'] is False
wait_for(lambda: status() == {'state': 'idle', 'desired': False})
assert set_service_tunnel_desired('test', True)['desired'] is True
wait_for(lambda: status() == {'state': 'connected', 'desired': True})
# Real CLI routes through the service without constructing its own core.
from cslvpn_client import cli, core
core.ClientCore.__init__ = lambda *a, **kw: (_ for _ in ()).throw(AssertionError('local core opened'))
assert cli.main(['disconnect', '--network', 'test']) == 0
wait_for(lambda: status() == {'state': 'idle', 'desired': False})
assert cli.main(['connect', '--network', 'test']) == 0
wait_for(lambda: status() == {'state': 'connected', 'desired': True})
# Exercise the same service with actual UI and no in-process core.
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
from PySide6.QtWidgets import QApplication
from cslvpn_client.ui.service_window import ServiceWindow
app = QApplication([])
window = ServiceWindow()
window.show()
def ui_ready():
    app.processEvents()
    return 'test' in window._tunnel_controls and window._tunnel_controls['test'][1].isEnabled()
wait_for(ui_ready)
label, button = window._tunnel_controls['test']
assert button.text() == 'Отключить' and 'handshake не проверен' in label.text()
button.click()
def disconnected():
    app.processEvents()
    return status() == {'state': 'idle', 'desired': False}
wait_for(disconnected)
window.close()
app.processEvents()
assert query_status()['service'] == 'running'
set_service_network_auto_connect('test', False)
print('Simulated auto-connect and GUI/CLI control over SCM pipe: OK')
