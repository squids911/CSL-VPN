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
window.close()
app.processEvents()
print("GUI service health (experimental): OK", "unavailable" if "--unavailable" in sys.argv else "available")
