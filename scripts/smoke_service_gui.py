"""Offscreen GUI integration check against the experimental Windows service."""
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
os.environ["CSLVPN_EXPERIMENTAL_SERVICE"] = "1"
os.environ["CSLVPN_DRY_RUN"] = "1"
os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["CSLVPN_CLIENT_DATA"] = tempfile.mkdtemp(prefix="cslvpn-service-gui-")

from PySide6.QtWidgets import QApplication
from cslvpn_client.settings import ClientState, NetworkProfile
from cslvpn_client.ui.window import MainWindow
from cslvpn_client.ui.dialogs import SettingsDialog
from cslvpn_client.service_pipe import get_service_preferences, set_service_preferences

app = QApplication([])
state = ClientState(auto_connect=False, minimize_to_tray=False)
state.networks["test"] = NetworkProfile(slug="test", name="Test", member_id=1,
                                         agent_token="fake", vpn_ip="10.0.0.1")
window = MainWindow(state=state)
window.show()
expected = "недоступна" if "--unavailable" in sys.argv else "без управления VPN); сетей: 1"
deadline = time.monotonic() + 15
while time.monotonic() < deadline:
    app.processEvents()
    if window.service_label and expected in window.service_label.text():
        break
    time.sleep(0.05)
else:
    raise AssertionError(f"GUI failed to show service state: expected {expected!r}")
if "--unavailable" not in sys.argv:
    original = get_service_preferences()
    assert window.state.minimize_to_tray == original["minimize_to_tray"]
    dialog = SettingsDialog(window.core, window)
    # Another client changes notifications while this dialog is open. Saving
    # only the changed tray flag must not undo that independent update.
    concurrent_notification = not original["notifications"]
    set_service_preferences({"notifications": concurrent_notification})
    dialog.tray.setChecked(not original["minimize_to_tray"])
    dialog.show()
    dialog.accept()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and dialog.isVisible():
        app.processEvents()
        time.sleep(0.05)
    assert not dialog.isVisible(), "GUI did not save service preferences"
    assert get_service_preferences()["minimize_to_tray"] is (not original["minimize_to_tray"])
    assert get_service_preferences()["notifications"] is concurrent_notification
    assert window.state.notifications is concurrent_notification
    assert window.state.minimize_to_tray is (not original["minimize_to_tray"])
    set_service_preferences(original)
window.close()
app.processEvents()
print("GUI service health (experimental): OK", "unavailable" if "--unavailable" in sys.argv else "available")
