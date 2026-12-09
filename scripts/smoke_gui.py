#!/usr/bin/env python3
"""Smoke-проверка GUI клиента без дисплея (PySide6, QT_QPA_PLATFORM=offscreen).

Строит главное окно на поддельном профиле из двух сетей, прогоняет основные
сценарии (индикатор протоколов, секции и участники, поиск, debug mode, диалоги,
кнопка питания, закрытие окна) и падает с кодом 1 при любой ошибке.

Запуск:
    CSLVPN_DRY_RUN=1 CSLVPN_CLIENT_DATA=/tmp/cslvpn-gui-smoke python3 scripts/smoke_gui.py

Если задать CSLVPN_SMOKE_SHOTS=<каталог>, сохраняет скриншоты окна.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "client"))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("CSLVPN_DRY_RUN", "1")
os.environ.setdefault("CSLVPN_CLIENT_DATA", tempfile.mkdtemp(prefix="cslvpn-gui-smoke-"))

from PySide6.QtWidgets import QApplication, QLabel, QPushButton  # noqa: E402

from cslvpn_client.core import Status  # noqa: E402
from cslvpn_client.settings import ClientState, NetworkProfile  # noqa: E402
from cslvpn_client.tunnel import tunnel_key  # noqa: E402
from cslvpn_client.ui import dialogs  # noqa: E402
from cslvpn_client.ui.theme import STYLESHEET  # noqa: E402
from cslvpn_client.ui.window import MainWindow  # noqa: E402

SHOTS = os.getenv("CSLVPN_SMOKE_SHOTS", "")
FAILURES: list[str] = []


def check(condition: bool, message: str) -> None:
    if condition:
        print(f"  ✔ {message}")
    else:
        print(f"  ✖ {message}")
        FAILURES.append(message)


def peers(prefix: str, count: int, self_ip: str) -> list[dict]:
    items = []
    for i in range(count):
        ip = f"{prefix}.{10 + i}"
        items.append({
            "member_id": i + 1, "hostname": f"PC-{i:02d}", "vpn_ip": ip,
            "online": i % 3 != 2, "is_self": ip == self_ip, "blocked": False,
            "os": "windows", "protocol": "wireguard", "last_seen_at": None,
            "rx_bytes": 1024 * i, "tx_bytes": 2048 * i,
        })
    return items


def main() -> int:
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    app.setStyleSheet(STYLESHEET)

    state = ClientState(server="https://v.csl.by")
    state.auto_connect = False
    state.networks["ofis"] = NetworkProfile(
        slug="ofis", name="Офис Минск", member_id=1, agent_token="fake-token-1",
        vpn_ip="10.255.0.2", protocol="wireguard", network_cidr="10.255.0.0/24",
        configs={"wireguard": {"config": "[Interface]\nPrivateKey = x\n"},
                 "wireguard-exit": {"config": "[Interface]\nPrivateKey = x\nAllowedIPs = 0.0.0.0/0\n"}},
        speedtest_url="http://10.255.0.1:8080")
    state.networks["dev"] = NetworkProfile(
        slug="dev", name="Разработка", member_id=2, agent_token="fake-token-2",
        vpn_ip="10.255.10.2", protocol="wireguard", network_cidr="10.255.10.0/24",
        configs={"wireguard": {"config": "[Interface]\nPrivateKey = y\n"},
                 "wireguard-exit": {"config": "[Interface]\nPrivateKey = y\nAllowedIPs = 0.0.0.0/0\n"}},
        speedtest_url="http://10.255.10.1:8080")

    print("Главное окно")
    window = MainWindow(state=state)
    window.core.probe_peer = lambda ip: {"online": True, "rtt_ms": 12.3, "method": "tcp"}
    window.show()
    app.processEvents()
    from cslvpn_client.ui.widgets import MemberRow

    online_row = MemberRow({"hostname": "online", "vpn_ip": "10.0.0.2", "online": True})
    online_row.set_latency(None, False)
    check(online_row.icon._online, "неудачный ping не меняет онлайн-статус сервера")
    offline_row = MemberRow({"hostname": "offline", "vpn_ip": "10.0.0.3", "online": False})
    offline_row.set_latency(5.0, True)
    check(not offline_row.icon._online, "успешный ping не меняет офлайн-статус сервера")
    check(len(window.sections) == 2, "две секции сетей")
    check(window.empty_hint.isVisible() is False, "подсказка «нет сетей» скрыта")
    check(len(window.findChildren(QLabel)) > 10, "виджеты созданы")
    check(window.card.button.isVisible(), "круглая кнопка на карточке устройства")

    print("Режим офиса")
    office_dialog = dialogs.NetworkDialog(window.core, "ofis", window)
    check(not office_dialog.office_mode.isChecked(), "офисный режим по умолчанию выключен")
    check(office_dialog.office_host.text() == "10.254.100.252", "внутренний адрес задан")
    office_dialog.office_mode.setChecked(True)
    office_dialog._apply_office()
    check(state.networks["ofis"].office_mode, "настройка сети сохранена")
    check(not state.networks["dev"].office_mode, "другая сеть не изменена")
    office_dialog.office_mode.setChecked(False)
    office_dialog._apply_office()
    check(not state.networks["ofis"].office_mode, "обычный режим восстановлен")
    office_dialog.close()

    print("Подключение двух сетей")
    for slug in ("ofis", "dev"):
        window.core.sessions[slug].peers = peers(
            "10.255.0" if slug == "ofis" else "10.255.10", 6,
            state.networks[slug].vpn_ip)
        window._on_peers(slug, {"peers": window.core.sessions[slug].peers, "self": 1})
        window.core._status(slug, Status("connected", f"Подключено · {slug}"))
    app.processEvents()
    pills = [window.proto_box.itemAt(i).widget() for i in range(window.proto_box.count())]
    pills = [p for p in pills if p is not None]
    check(len(pills) == 2, "вверху два индикатора протоколов")
    check(any("WireGuard" in p.text() for p in pills), "индикатор WireGuard")
    check(any("SSTP" in p.text() for p in pills), "индикатор SSTP")
    check("10.255.0.2" in window.card.ips.text() and "10.255.10.2" in window.card.ips.text(),
          "на карточке устройства оба адреса")
    check(window.card.badge.text() == "В сети", "статус «В сети»")
    check(all(s.button.text() == "Отключить" for s in window.sections.values()),
          "кнопки секций переключились на «Отключить»")
    rows = window.sections["ofis"].rows
    check(len(rows) == 6, "шесть участников в секции «Офис»")
    check("PC-00" in rows["10.255.0.10"].name.text(), "строка участника содержит имя")
    if SHOTS:
        Path(SHOTS).mkdir(parents=True, exist_ok=True)
        window.grab().save(str(Path(SHOTS) / "01-connected.png"))

    print("Задержка участников")
    window._apply_probe("ofis", "10.255.0.10", {"online": True, "rtt_ms": 12.3, "method": "tcp"})
    check("мс" in rows["10.255.0.10"].latency.text(), "задержка показана в строке")

    print("Поиск")
    window.search.setText("pc-03")
    app.processEvents()
    visible = [r for r in rows.values() if r.isVisible()]
    check(len(visible) == 1 and visible[0].hostname == "PC-03", "фильтр оставил одного участника")
    window.search.setText("")
    app.processEvents()
    check(all(r.isVisible() for r in rows.values()), "фильтр сброшен")

    print("Debug mode")
    check(window.log_pane.isVisible() is False, "панель логов скрыта по умолчанию")
    window._apply_debug(True)
    app.processEvents()
    check(window.log_pane.isVisible(), "панель логов показана после включения debug mode")
    check(window.log_view.blockCount() >= 1, "в журнале есть записи")
    check(window.log.file_path is not None and window.log.file_path.exists(),
          "журнал пишется в файл")
    if SHOTS:
        window.grab().save(str(Path(SHOTS) / "02-debug.png"))
    window.level.setCurrentText("ERROR")
    app.processEvents()
    window.level.setCurrentText("Все")
    window._apply_debug(False)
    app.processEvents()
    check(window.log_pane.isVisible() is False, "панель логов снова скрыта")

    print("Диалоги")
    for name, factory in (
        ("настройки", lambda: dialogs.SettingsDialog(window.core, window)),
        ("параметры сети", lambda: dialogs.NetworkDialog(window.core, "ofis", window)),
        ("тест скорости (сервер)", lambda: dialogs.SpeedTestDialog(window.core, "ofis", parent=window)),
        ("тест скорости (участник)",
         lambda: dialogs.SpeedTestDialog(window.core, "ofis", "10.255.0.10", "PC-00", window)),
        ("L2TP/IPsec", lambda: dialogs.L2tpDialog(window.core, "ofis", window)),
        ("Android", lambda: dialogs.AndroidDialog(window.core, "ofis", window)),
        ("новая сеть", lambda: dialogs.NewNetworkDialog(window.core, "", window)),
        ("добавление сети", lambda: dialogs.AddNetworkDialog(window.core, window)),
        ("о программе", lambda: dialogs.AboutDialog(window)),
    ):
        try:
            dialog = factory()
            dialog.show()
            app.processEvents()
            if SHOTS and name in {"настройки", "тест скорости (участник)", "добавление сети"}:
                dialog.grab().save(str(Path(SHOTS) / f"dlg-{name.replace(' ', '_')}.png"))
            dialog.close()
            app.processEvents()
            check(True, f"диалог «{name}» открывается и закрывается")
        except Exception as exc:  # noqa: BLE001
            check(False, f"диалог «{name}»: {exc!r}")

    print("Настройки: сохранение")
    settings = dialogs.SettingsDialog(window.core, window)
    settings.debug.setChecked(True)
    settings.interval.setValue(20)
    settings.level.setCurrentText("TRACE")
    settings.accept()
    check(state.debug_mode is True and state.peers_interval == 20, "настройки сохранены в профиль")
    check(state.log_level == "TRACE" and window.core.log.min_level == "TRACE",
          "уровень журнала применён к ядру")
    window._apply_debug(state.debug_mode)

    print("Обновление клиента")
    from cslvpn_client.updater import UpdateInfo

    info = UpdateInfo(available=True, version="9.9.9", current="0.3.0",
                      url="http://127.0.0.1/download/latest/windows-setup", size=95_000_000)
    window._on_update_info(info)
    app.processEvents()
    check(window.update_pill.isVisible() and "9.9.9" in window.update_pill.text(),
          "пилюля обновления появилась в верхней панели")
    check(state.last_notified_version == "9.9.9", "версия запомнена (трей напомнит один раз)")
    window._on_update_info(info)
    app.processEvents()  # повторное событие той же версии — без повторного напоминания
    dialog = dialogs.UpdateDialog(window.core, info, window)
    dialog.show()
    app.processEvents()
    if SHOTS:
        dialog.grab().save(str(Path(SHOTS) / "dlg-обновление.png"))
    dialog.close()
    info_none = UpdateInfo(available=False, version="0.3.0", current="0.3.0")
    window._on_update_info(info_none)
    app.processEvents()
    check(window.update_pill.isVisible() is False, "пилюля скрывается, если версия актуальна")

    print("Настройки: отправка журнала и уровни")
    settings2 = dialogs.SettingsDialog(window.core, window)
    check(settings2.level.count() == 5, "в выборе уровня журнала 5 значений")
    buttons = [b.text() for b in settings2.findChildren(QPushButton)]
    check("Отправить журнал на сервер" in buttons, "кнопка отправки журнала на сервер есть")
    check("Проверить обновление" in buttons, "кнопка проверки обновления есть")
    settings2.close()

    print("Кнопка питания и завершение")
    buttons = [b for b in window.findChildren(QPushButton) if b.text() == "Отключить"]
    check(len(buttons) >= 2, "кнопки отключения на месте")
    window.card.button.clicked.emit()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and any(
            s.status.state == "connected" for s in window.core.sessions.values()):
        app.processEvents()
        time.sleep(0.05)
    app.processEvents()  # доставляем сигналы статуса из рабочих потоков в GUI
    time.sleep(0.1)
    app.processEvents()
    check(all(s.status.state == "idle" for s in window.core.sessions.values()),
          "кнопка питания отключила все сети")
    check(window.card.badge.text() == "Не в сети", "статус «Не в сети»")
    window.close()
    app.processEvents()
    check(True, "окно закрыто")

    print("Имена туннелей")
    check(tunnel_key("ofis") != tunnel_key("dev"), "у сетей разные имена интерфейсов")

    if FAILURES:
        print(f"\nПровалено проверок: {len(FAILURES)}")
        for item in FAILURES:
            print(f"  - {item}")
        return 1
    print("\nsmoke_gui: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
