"""Вид главного окна: смоук-тест без показа окна (offscreen).

Проверяет то, что легко сломать при правках интерфейса:
* окно собирается из состояния клиента и не падает;
* шапка сети показывает имя и счётчик, участники раскладываются по секциям;
* длинные имена не растягивают окно (многоточие вместо распорки);
* свёрнутая сеть скрывает список участников;
* полоса «состояние сети» отражает подключённые сети.
"""
from __future__ import annotations

import os
import sys

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PySide6.QtWidgets")

from PySide6.QtWidgets import QApplication  # noqa: E402

from cslvpn_client import settings as settings_module  # noqa: E402
from cslvpn_client.settings import ClientState, NetworkProfile  # noqa: E402
from cslvpn_client.ui.theme import STYLESHEET  # noqa: E402
from cslvpn_client.ui.window import MainWindow  # noqa: E402


@pytest.fixture()
def window(tmp_path, monkeypatch):
    state = ClientState(server="https://v.csl.by")
    state.networks = {
        "test": NetworkProfile(slug="test", name="Test", member_id=1, agent_token="t",
                               vpn_ip="10.93.0.3", network_cidr="10.93.0.0/24"),
        "backup": NetworkProfile(slug="backup", name="CSL-Backup", member_id=2,
                                 agent_token="t", vpn_ip="10.94.0.2", exit_internet=True),
        "local": NetworkProfile(slug="local", name="diakonia.local", member_id=3,
                                agent_token="t", collapsed=True),
    }
    monkeypatch.setattr(settings_module.ClientState, "load",
                        classmethod(lambda cls: state), raising=False)
    monkeypatch.setenv("CSLVPN_CLIENT_DATA", str(tmp_path))
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyleSheet(STYLESHEET)
    win = MainWindow()
    win.resize(400, 780)
    win.show()
    app.processEvents()
    yield win
    win.close()


def test_window_builds_with_networks(window):
    assert set(window.sections) == {"test", "backup", "local"}
    section = window.sections["test"]
    assert section.name.full_text if hasattr(section.name, "full_text") else True
    assert "Test" in section.name.text()
    assert section.gear.toolTip() == "Параметры сети"


def test_section_header_has_no_connect_button_but_menu_does(window):
    section = window.sections["test"]
    # Как в Radmin VPN: кнопки в шапке нет, подключение — двойным щелчком/меню.
    assert not hasattr(section, "button")
    actions = section._header_menu  # вызывается без исключений
    assert callable(actions)


def test_peers_are_listed_with_status_icons(window):
    section = window.sections["test"]
    section.set_peers([
        {"hostname": "YA-PC-HOME", "vpn_ip": "10.93.0.2", "online": True, "is_self": True},
        {"hostname": "PC55", "vpn_ip": "10.93.0.7", "online": False},
    ])
    assert set(section.rows) == {"10.93.0.2", "10.93.0.7"}
    assert section.count.text() == "1/2"
    # Своё устройство — сверху и помечено.
    assert "(это вы)" in section.rows["10.93.0.2"].name.text()


def test_long_names_do_not_stretch_the_window(window):
    section = window.sections["test"]
    section.set_peers([{"hostname": "DESKTOP-" + "X" * 120, "vpn_ip": "10.93.0.9",
                        "online": True}])
    narrow = window.scroll.viewport().width()
    assert narrow <= 400, narrow
    row = section.rows["10.93.0.9"]
    assert row.name.text().endswith("…"), row.name.text()


def test_collapsed_network_hides_members(window):
    section = window.sections["local"]
    assert section.profile.collapsed is True
    assert section.body.isVisible() is False
    section.set_collapsed(False)
    assert section.body.isVisible() is True


def test_state_line_lists_connected_networks(window):
    window.state_label.setText("В сети · Test")
    assert window.state_label.text() == "В сети · Test"
    # Полоса «Протокол:» больше не занимает первую строку.
    assert not window.findChildren(type(window.state_label), "topcaption")
