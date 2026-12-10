"""Главное окно клиента CSL-VPN (PySide6).

Компоновка в духе Radmin VPN:
  * сверху — индикатор протоколов, на которых сейчас подключён клиент;
  * карточка устройства с круглой кнопкой включения, именем и адресами;
  * секции сетей со списком участников (статус, имя, адрес, задержка);
  * внизу — панель журнала (debug mode) и строка состояния.
"""
from __future__ import annotations

import html
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PySide6.QtCore import QByteArray, QObject, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QFont, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (QApplication, QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel,
                               QLineEdit, QMainWindow, QMenu, QMessageBox, QPlainTextEdit,
                               QPushButton, QScrollArea, QSystemTrayIcon, QVBoxLayout, QWidget)

from ..core import ClientCore, Status
from ..settings import APP_NAME, CLIENT_VERSION, data_dir, hostname, is_windows
from ..service_pipe import query_application_snapshot as query_service_status
from ..tunnel import dry_run, protocol_label
from .dialogs import (AboutDialog, AddNetworkDialog, Invoker, NetworkDialog, SettingsDialog,
                      SpeedTestDialog, run_async)
from .theme import ACCENT, BG2, FG, GREEN, LEVEL_COLORS, MUTED, RED, STYLESHEET, protocol_color
from .widgets import FlowLayout, NetworkSection, PcCard, Pill


class Bridge(QObject):
    """Сигналы из рабочих потоков ядра в GUI-поток."""

    status = Signal(str, object)
    stats = Signal(str, object)
    peers = Signal(str, object)
    error = Signal(str)
    enrolled = Signal(object)
    listener = Signal(str, bool, str)
    log = Signal(str, str)
    invoke = Signal(object)
    update_info = Signal(object)     # UpdateInfo — проверка обновления завершена
    log_sent = Signal(bool, str)     # (ok, message) — журнал ушёл на сервер


def make_icon(state: str = "off") -> QIcon:
    """Значок приложения/трея: круг с цветом состояния."""
    color = {"on": GREEN, "connecting": ACCENT, "error": RED}.get(state, MUTED)
    pixmap = QPixmap(64, 64)
    pixmap.fill(QColor(0, 0, 0, 0))
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QPen(QColor(color), 5))
    painter.setBrush(QColor(BG2))
    painter.drawEllipse(6, 6, 52, 52)
    painter.setPen(QPen(QColor(FG), 5))
    painter.drawArc(20, 20, 24, 24, 130 * 16, 280 * 16)
    painter.drawLine(32, 14, 32, 30)
    painter.end()
    return QIcon(pixmap)


def _human(n: int | float) -> str:
    n = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} ТБ"


class MainWindow(QMainWindow):
    def __init__(self, state=None, setup_only: bool = False, tray_only: bool = False):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.resize(400, 780)
        self.setWindowIcon(make_icon("off"))
        self.core = ClientCore(state=state)
        self.log = self.core.log
        self.state = self.core.state
        self.bridge = Bridge()
        self.invoker = Invoker()
        self.invoker.invoke.connect(lambda fn: fn())
        self.sections: dict[str, NetworkSection] = {}
        self._stats: dict[str, dict] = {}
        self._really_quit = False
        self._probing = False
        self._pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="cslvpn-probe")
        self._tray_hint_shown = False
        self._wire_core()
        self._build_ui()
        self._service_probe_running = False
        self._service_prefs_epoch = 0
        self.service_timer = None
        if self.service_label is not None:
            self.service_timer = QTimer(self)
            self.service_timer.setInterval(15_000)
            self.service_timer.timeout.connect(self._check_service_status)
            self.service_timer.start()
            QTimer.singleShot(100, self._check_service_status)
        self._build_tray()
        self._restore_geometry()
        self.log.set_level(self.state.log_level)
        self._apply_debug(self.state.debug_mode)
        self._rebuild_sections()
        self._refresh_top()
        self.probe_timer = QTimer(self)
        self.probe_timer.setInterval(max(5, self.state.peers_interval) * 1000)
        self.probe_timer.timeout.connect(self._probe_peers)
        self.probe_timer.start()
        self._update_info = None
        self.update_timer = QTimer(self)
        self.update_timer.setInterval(24 * 3600 * 1000)  # раз в сутки
        self.update_timer.timeout.connect(self._check_update_bg)
        self.update_timer.start()
        QTimer.singleShot(20_000, self._check_update_bg)  # и вскоре после запуска
        if setup_only or not self.state.enrolled:
            QTimer.singleShot(250, self._add_network)
        elif self.state.auto_connect and not tray_only:
            QTimer.singleShot(400, self._auto_connect)
        elif self.state.auto_connect:
            self._auto_connect()
        if tray_only and self.tray is not None:
            QTimer.singleShot(0, self.hide)

    # ------------------------------------------------------------------ #
    # Связь с ядром
    # ------------------------------------------------------------------ #
    def _check_service_status(self) -> None:
        if self.service_label is None or self._service_probe_running or self._really_quit:
            return
        self._service_probe_running = True
        epoch = self._service_prefs_epoch

        def done(result):
            self._service_probe_running = False
            if not self._really_quit:
                prefs = result.get("preferences", {})
                if isinstance(prefs, dict) and epoch == self._service_prefs_epoch:
                    for name in ("notifications", "minimize_to_tray"):
                        if type(prefs.get(name)) is bool:
                            setattr(self.state, name, prefs[name])
                count = result.get("total_networks", 0)
                if type(count) is not int or count < 0:
                    count = 0
                self.service_label.setText(
                    f"Экспериментальная служба: доступна (без управления VPN); сетей: {count}")

        def failed(_exc):
            self._service_probe_running = False
            if not self._really_quit:
                self.service_label.setText("Экспериментальная служба: недоступна")

        run_async(query_service_status, invoker=self.invoker, on_done=done, on_error=failed)

    def _service_preferences_changed(self, prefs: dict) -> None:
        # Ignore older snapshots still in flight after a successful write.
        self._service_prefs_epoch += 1
        for name in ("notifications", "minimize_to_tray"):
            if type(prefs.get(name)) is bool:
                setattr(self.state, name, prefs[name])

    def _wire_core(self) -> None:
        events = self.core.events
        events.on_status = lambda slug, st: self.bridge.status.emit(slug, st)
        events.on_stats = lambda slug, stats: self.bridge.stats.emit(slug, stats)
        events.on_peers = lambda slug, data: self.bridge.peers.emit(slug, data)
        events.on_error = lambda msg: self.bridge.error.emit(msg)
        events.on_enrolled = lambda res: self.bridge.enrolled.emit(res)
        events.on_listener = lambda slug, ok, msg: self.bridge.listener.emit(slug, ok, msg)
        events.on_log_sent = lambda ok, msg: self.bridge.log_sent.emit(ok, msg)
        self.log.subscribe(lambda rec: self.bridge.log.emit(rec.level, rec.formatted()))
        b = self.bridge
        b.status.connect(self._on_status)
        b.stats.connect(self._on_stats)
        b.peers.connect(self._on_peers)
        b.error.connect(self._on_error)
        b.enrolled.connect(lambda _res: self._rebuild_sections())
        b.listener.connect(self._on_listener)
        b.log.connect(self._on_log)
        b.invoke.connect(lambda fn: fn())
        b.update_info.connect(self._on_update_info)
        b.log_sent.connect(self._on_log_sent)

    # ------------------------------------------------------------------ #
    # Интерфейс
    # ------------------------------------------------------------------ #
    def _build_ui(self) -> None:
        self._build_menu()
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # --- строка состояния сети (вместо громоздкой полосы «Протокол:») ---
        # В Radmin VPN вертикали экономит каждая строка: активные подключения
        # показываем пилюлями в правой части заголовка окна.
        self.topbar = QFrame()
        self.topbar.setObjectName("topbar")
        top = QHBoxLayout(self.topbar)
        top.setContentsMargins(12, 4, 12, 4)
        top.setSpacing(8)
        self.state_label = QLabel("Не в сети")
        self.state_label.setObjectName("muted")
        top.addWidget(self.state_label)
        self.proto_box = FlowLayout(spacing=6)
        top.addLayout(self.proto_box, 1)
        self.update_pill = QPushButton("")
        self.update_pill.setObjectName("accent")
        self.update_pill.setStyleSheet("padding: 3px 10px; border-radius: 11px; font-weight: 600;")
        self.update_pill.setCursor(Qt.CursorShape.PointingHandCursor)
        self.update_pill.setVisible(False)
        self.update_pill.clicked.connect(self._open_update_dialog)
        top.addWidget(self.update_pill, 0, Qt.AlignmentFlag.AlignTop)
        root.addWidget(self.topbar)
        self.service_label = None
        # Only for developer/CI testing. The service cannot manage connections yet.
        if os.getenv("CSLVPN_EXPERIMENTAL_SERVICE") == "1":
            self.service_label = QLabel("Экспериментальная служба: проверка…")
            self.service_label.setObjectName("muted")
            self.service_label.setToolTip("Проверка связи; эта служба пока не управляет VPN.")
            root.addWidget(self.service_label)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)
        self.card = PcCard(hostname())
        self.card.power.connect(self._power)
        layout.addWidget(self.card)

        search_row = QHBoxLayout()
        search_row.setSpacing(6)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Поиск участника по имени или адресу")
        self.search.textChanged.connect(self._apply_filter)
        add_btn = QPushButton("＋ Сеть")
        add_btn.setToolTip("Добавить ещё одну сеть")
        add_btn.clicked.connect(self._add_network)
        search_row.addWidget(self.search, 1)
        search_row.addWidget(add_btn)
        layout.addLayout(search_row)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.sections_widget = QWidget()
        self.sections_layout = QVBoxLayout(self.sections_widget)
        self.sections_layout.setContentsMargins(0, 0, 0, 0)
        self.sections_layout.setSpacing(6)
        self.sections_layout.addStretch(1)
        self.scroll.setWidget(self.sections_widget)
        layout.addWidget(self.scroll, 1)
        self.empty_hint = QLabel("Пока нет ни одной сети.\nНажмите «＋ Сеть», чтобы подключиться.")
        self.empty_hint.setObjectName("muted")
        self.empty_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.empty_hint)
        root.addWidget(content, 1)

        # --- панель журнала (debug mode) ---
        self.log_pane = QFrame()
        self.log_pane.setObjectName("logpane")
        log_layout = QVBoxLayout(self.log_pane)
        log_layout.setContentsMargins(8, 6, 8, 8)
        log_layout.setSpacing(6)
        head = QHBoxLayout()
        title = QLabel("Журнал")
        title.setObjectName("muted")
        self.level = QComboBox()
        for name in ("Все", "TRACE", "DEBUG", "INFO", "WARN", "ERROR"):
            self.level.addItem(name)
        self.level.setFixedWidth(84)
        self.level.currentTextChanged.connect(lambda _t: self._refill_log())
        clear = QPushButton("Очистить")
        clear.clicked.connect(self._clear_log)
        export = QPushButton("Экспорт")
        export.clicked.connect(self._export_log)
        hide = QPushButton("Скрыть")
        hide.clicked.connect(lambda: self._set_debug(False))
        for btn in (clear, export, hide):
            btn.setStyleSheet("padding: 4px 10px;")
        head.addWidget(title)
        head.addStretch(1)
        head.addWidget(self.level)
        head.addWidget(clear)
        head.addWidget(export)
        head.addWidget(hide)
        log_layout.addLayout(head)
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(5000)
        self.log_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.log_view.setStyleSheet("font-family: Consolas, 'DejaVu Sans Mono', monospace; "
                                    "font-size: 9pt;")
        self.log_view.setMinimumHeight(170)
        log_layout.addWidget(self.log_view)
        self.log_pane.setVisible(False)
        root.addWidget(self.log_pane)

        status = self.statusBar()
        self.sb_server = QLabel(self.state.server)
        self.sb_traffic = QLabel("↓ 0 Б  ↑ 0 Б")
        self.sb_version = QLabel(f"v{CLIENT_VERSION}")
        status.addWidget(self.sb_server, 1)
        status.addPermanentWidget(self.sb_traffic)
        status.addPermanentWidget(self.sb_version)
        self._enable_dark_titlebar()

    def _build_menu(self) -> None:
        bar = self.menuBar()
        system = bar.addMenu("Система")
        system.addAction(QAction("Настройки…", self, triggered=self._open_settings))
        system.addAction(QAction("Проверить обновление…", self,
                                 triggered=self._check_update_manual))
        system.addAction(QAction("Открыть папку профилей", self, triggered=self._open_data_dir))
        system.addSeparator()
        system.addAction(QAction("Выход", self, triggered=self._quit))
        network = bar.addMenu("Сеть")
        network.addAction(QAction("Добавить сеть…", self, triggered=self._add_network))
        network.addAction(QAction("Подключить все", self, triggered=self._connect_all))
        network.addAction(QAction("Отключить все", self, triggered=self._disconnect_all))
        network.addSeparator()
        network.addAction(QAction("Тест скорости до сервера…", self, triggered=self._speedtest_server))
        help_menu = bar.addMenu("Справка")
        help_menu.addAction(QAction("О программе", self, triggered=lambda: AboutDialog(self).exec()))

    def _build_tray(self) -> None:
        self.tray: QSystemTrayIcon | None = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(make_icon("off"), self)
        self.tray.setToolTip(APP_NAME)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.show()
        self._rebuild_tray_menu()

    def _rebuild_tray_menu(self) -> None:
        if self.tray is None:
            return
        menu = QMenu()
        menu.addAction("Открыть окно", self._show_window)
        menu.addSeparator()
        for slug, profile in self.state.networks.items():
            sub = menu.addMenu(profile.name or slug)
            connected = self.core.is_connected(slug)
            sub.addAction("Отключить" if connected else "Подключить",
                          lambda s=slug: self._toggle_network(s, connected))
            sub.addAction("Параметры сети…", lambda s=slug: self._open_network(s))
            exit_on = bool(getattr(profile, "exit_internet", False))
            sub.addSeparator()
            sub.addAction("Выключить выход в интернет" if exit_on else "Выход в интернет через узел",
                          lambda s=slug, e=exit_on: self._on_section_action(
                              s, "exit_off" if e else "exit_on"))
            sub.addAction("Выбрать узел выхода…", lambda s=slug: self._show_exit_nodes(s))
        if self.state.networks:
            menu.addAction("Подключить все", self._connect_all)
            menu.addAction("Отключить все", self._disconnect_all)
            menu.addSeparator()
        menu.addAction("Настройки…", self._open_settings)
        menu.addAction("Выход", self._quit)
        self.tray.setContextMenu(menu)

    def _on_tray_activated(self, reason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger,
                      QSystemTrayIcon.ActivationReason.DoubleClick):
            self._show_window()

    def _show_window(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    # ------------------------------------------------------------------ #
    # Секции сетей
    # ------------------------------------------------------------------ #
    def _rebuild_sections(self) -> None:
        for section in self.sections.values():
            self.sections_layout.removeWidget(section)
            section.deleteLater()
        self.sections.clear()
        for slug, profile in self.state.networks.items():
            section = NetworkSection(slug, profile)
            section.toggle.connect(self._toggle_network)
            section.configure.connect(self._open_network)
            section.member_action.connect(self._on_member_action)
            section.section_action.connect(self._on_section_action)
            session = self.core.sessions.get(slug)
            section.exit_pill.setVisible(bool(getattr(profile, "exit_internet", False)))
            if session is not None:
                section.set_state(session.status.state)
                if session.peers:
                    section.set_peers(session.peers)
            self.sections_layout.insertWidget(self.sections_layout.count() - 1, section)
            self.sections[slug] = section
        self.empty_hint.setVisible(not self.state.networks)
        self.scroll.setVisible(bool(self.state.networks))
        self._apply_filter(self.search.text())
        self._refresh_top()
        self._rebuild_tray_menu()

    def _section(self, slug: str) -> NetworkSection:
        section = self.sections.get(slug)
        if section is None:
            self._rebuild_sections()
            section = self.sections.get(slug)
        return section

    def _apply_filter(self, text: str) -> None:
        for section in self.sections.values():
            section.apply_filter(text)

    # ------------------------------------------------------------------ #
    # Верхний индикатор и карточка устройства
    # ------------------------------------------------------------------ #
    def _refresh_top(self) -> None:
        self.proto_box.clear()
        states = {slug: s.status.state for slug, s in self.core.sessions.items()}
        connected = [slug for slug, st in states.items() if st == "connected"]
        connecting = [slug for slug, st in states.items() if st == "connecting"]
        for slug in connected:
            profile = self.state.networks[slug]
            self.proto_box.addWidget(Pill(f"● {protocol_label(profile.protocol)} · {profile.name}",
                                          protocol_color(profile.protocol)))
        if not connected:
            label = QLabel("нет активных подключений")
            label.setObjectName("muted")
            self.proto_box.addWidget(label)
        self.state_label.setText(
            ("В сети · " + ", ".join(self.state.networks[s].name or s for s in connected))
            if connected else ("Подключение…" if connecting else "Не в сети"))
        if connecting:
            state = "connecting"
        elif connected:
            state = "on"
        elif "error" in states.values():
            state = "error"
        else:
            state = "off"
        addresses = [f"{self.state.networks[s].name}: {self.state.networks[s].vpn_ip}"
                     for s in connected]
        total = len([p for p in self.state.networks.values() if p.enrolled])
        summary = f"{len(connected)} из {total} сетей подключено" if total else ""
        self.card.set_status(state, addresses, summary)
        icon = make_icon(state)
        self.setWindowIcon(icon)
        if self.tray is not None:
            self.tray.setIcon(icon)
            tip = f"{APP_NAME} — " + ("; ".join(
                f"{self.state.networks[s].name} ({protocol_label(self.state.networks[s].protocol)})"
                for s in connected) if connected else "не подключено")
            self.tray.setToolTip(tip)

    # ------------------------------------------------------------------ #
    # События ядра
    # ------------------------------------------------------------------ #
    def _on_status(self, slug: str, st: Status) -> None:
        section = self._section(slug)
        if section is not None:
            section.set_state(st.state)
            section.set_error(st.text if st.state == "error" else "")
            if st.state == "connected":
                section.set_collapsed(False)
        self._refresh_top()
        self._rebuild_tray_menu()
        profile = self.state.networks.get(slug)
        name = profile.name if profile else slug
        if st.state == "connected":
            self._notify("Подключено", f"{name}: {st.text.split('·')[-1].strip()} "
                                       f"({protocol_label(profile.protocol if profile else '')})")
        elif st.state == "error":
            self._notify("Ошибка подключения", f"{name}: {st.text}")
        elif st.state == "idle" and not dry_run():
            self._notify("Отключено", name)

    def _on_stats(self, slug: str, stats: dict) -> None:
        self._stats[slug] = stats
        rx = sum(s.get("rx", 0) for s in self._stats.values())
        tx = sum(s.get("tx", 0) for s in self._stats.values())
        self.sb_traffic.setText(f"↓ {_human(rx)}  ↑ {_human(tx)}")

    def _on_peers(self, slug: str, data: dict) -> None:
        section = self._section(slug)
        if section is None:
            return
        section.set_peers(data.get("peers", []), data.get("self"))
        self._probe_peers()

    def _on_error(self, message: str) -> None:
        self.statusBar().showMessage(message, 8000)
        self.log.error("gui", message)

    def _on_listener(self, slug: str, ok: bool, message: str) -> None:
        profile = self.state.networks.get(slug)
        name = profile.name if profile else slug
        if ok:
            self.log.info("gui", f"[{name}] приём тестов скорости включён: {message}")
        else:
            self.log.warn("gui", f"[{name}] приём тестов скорости не включён: {message}")

    def _on_log(self, level: str, text: str) -> None:
        if not self.log_pane.isVisible():
            return
        if not self._level_ok(level):
            return
        self._append_log(level, text)

    def _level_ok(self, level: str) -> bool:
        selected = self.level.currentText()
        if selected == "Все":
            return True
        order = {"TRACE": 5, "DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40}
        return order.get(level, 20) >= order.get(selected, 10)

    def _append_log(self, level: str, text: str) -> None:
        color = LEVEL_COLORS.get(level, FG)
        self.log_view.appendHtml(
            f'<pre style="margin:0; color:{color}">{html.escape(text)}</pre>')

    def _refill_log(self) -> None:
        self.log_view.clear()
        for record in self.log.records():
            if self._level_ok(record.level):
                self._append_log(record.level, record.formatted())

    def _clear_log(self) -> None:
        self.log.clear()
        self.log_view.clear()

    def _export_log(self) -> None:
        name, _ = QFileDialog.getSaveFileName(self, "Экспорт журнала", "cslvpn-log.txt",
                                              "Текст (*.txt)")
        if name:
            try:
                self.log.export(Path(name))
            except OSError as exc:
                QMessageBox.critical(self, APP_NAME, f"Не удалось сохранить: {exc}")

    # ------------------------------------------------------------------ #
    # Debug mode
    # ------------------------------------------------------------------ #
    def _apply_debug(self, enabled: bool) -> None:
        self.state.debug_mode = enabled
        self.log.set_debug(enabled, data_dir() / "logs")
        self.log_pane.setVisible(enabled)
        if enabled:
            self._refill_log()
            self.log.info("gui", "debug mode включён: журнал пишется в "
                                 f"{self.log.file_path or data_dir() / 'logs'}")

    def _set_debug(self, enabled: bool) -> None:
        self._apply_debug(enabled)
        self.core.save()

    # ------------------------------------------------------------------ #
    # Действия
    # ------------------------------------------------------------------ #
    def _power(self) -> None:
        states = [s.status.state for s in self.core.sessions.values()]
        if any(st in {"connected", "connecting"} for st in states):
            self._disconnect_all()
        else:
            self._connect_all()

    def _connect_all(self) -> None:
        if not self.state.networks:
            self._add_network()
            return

        def worker() -> None:
            self.core.connect_all(auto_only=False)

        threading.Thread(target=worker, name="cslvpn-connect-all", daemon=True).start()

    def _disconnect_all(self) -> None:
        threading.Thread(target=self.core.disconnect_all, name="cslvpn-disconnect-all",
                         daemon=True).start()

    def _auto_connect(self) -> None:
        def worker() -> None:
            self.core.connect_all(auto_only=True)

        threading.Thread(target=worker, name="cslvpn-auto-connect", daemon=True).start()

    def _toggle_network(self, slug: str, connected: bool | None = None) -> None:
        if connected is None:
            connected = self.core.is_connected(slug)
        target = self.core.disconnect if connected else self.core.connect
        threading.Thread(target=target, args=(slug,), name=f"cslvpn-toggle-{slug}",
                         daemon=True).start()

    def _add_network(self) -> None:
        dialog = AddNetworkDialog(self.core, self)
        dialog.enrolled.connect(self._on_enrolled)
        dialog.exec()

    def _on_enrolled(self, result: dict) -> None:
        slug = (result.get("network") or {}).get("slug")
        self._rebuild_sections()
        if slug:
            threading.Thread(target=self.core.connect, args=(slug,),
                             name=f"cslvpn-connect-{slug}", daemon=True).start()

    def _open_network(self, slug: str) -> None:
        dialog = NetworkDialog(self.core, slug, self)
        dialog.changed.connect(self._on_network_changed)
        dialog.exec()

    def _on_network_changed(self) -> None:
        for slug, section in self.sections.items():
            profile = self.state.networks.get(slug)
            if profile is not None:
                section.set_protocol(profile.protocol)
        if set(self.sections) != set(self.state.networks):
            self._rebuild_sections()
        self._refresh_top()
        self._rebuild_tray_menu()

    def _open_settings(self) -> None:
        dialog = SettingsDialog(self.core, self)
        if dialog.exec() == dialog.DialogCode.Accepted:
            self._apply_debug(self.state.debug_mode)
            self.probe_timer.setInterval(max(5, self.state.peers_interval) * 1000)
            self.sb_server.setText(self.state.server)
            self._rebuild_tray_menu()

    def _open_data_dir(self) -> None:
        path = data_dir()
        if is_windows():
            os.startfile(str(path))  # noqa: S606 — открыть папку в проводнике
        else:
            import webbrowser

            webbrowser.open(path.as_uri())

    def _speedtest_server(self) -> None:
        slug = next(iter(self.core.connected_slugs()), self.core.default_slug)
        if not slug:
            QMessageBox.information(self, APP_NAME, "Сначала подключитесь к сети.")
            return
        SpeedTestDialog(self.core, slug, parent=self).exec()

    # ------------------------------------------------------------------ #
    # Участники
    # ------------------------------------------------------------------ #
    def _on_member_action(self, slug: str, ip: str, host: str, action: str) -> None:
        if action == "copy_ip":
            QApplication.clipboard().setText(ip)
            self.statusBar().showMessage(f"Скопирован адрес {ip}", 3000)
        elif action == "copy_name":
            QApplication.clipboard().setText(host)
            self.statusBar().showMessage(f"Скопировано имя {host}", 3000)
        elif action == "ping":
            self._probe_one(slug, ip, notify=True)
        elif action == "speedtest":
            SpeedTestDialog(self.core, slug, ip, host, self).exec()
        elif action == "rdp":
            self._open_rdp(ip)
        elif action == "folder":
            self._open_folder(ip)

    def _on_section_action(self, slug: str, action: str) -> None:
        """Правый клик по сети: выход в интернет через узел и прочее."""
        if action in ("exit_on", "exit_off"):
            enabled = action == "exit_on"
            if enabled:
                self.statusBar().showMessage("Включаю выход в интернет через узел…", 4000)
            else:
                self.statusBar().showMessage("Выключаю выход в интернет…", 4000)

            def done(status) -> None:
                self.statusBar().showMessage(
                    getattr(status, "text", "Готово"), 6000)
                self._rebuild_sections()

            def failed(exc) -> None:
                QMessageBox.critical(self, APP_NAME, f"Выход в интернет: {exc}")

            run_async(self.core.set_exit_internet, enabled, slug, "", invoker=self.invoker,
                      on_done=done, on_error=failed)
            return
        if action.startswith("exit_node:"):
            node = action.split(":", 1)[1]
            run_async(self.core.set_exit_internet, True, slug, node, invoker=self.invoker,
                      on_done=lambda st: self._rebuild_sections(),
                      on_error=lambda exc: QMessageBox.critical(self, APP_NAME, str(exc)))
            return

    def _show_exit_nodes(self, slug: str) -> None:
        """Каталог узлов выхода: клиент спрашивает сервер, рисует список."""
        def done(nodes) -> None:
            if not nodes:
                QMessageBox.information(
                    self, APP_NAME,
                    "Сервер не предлагает узлы выхода в интернет.\n"
                    "Администратор включает их в панели (Сети → узел выхода).")
                return
            menu = QMenu(self)
            for node in nodes:
                title = node.get("name") or node.get("host")
                desc = node.get("description") or f"{node.get('host')}:{node.get('port')}"
                menu.addAction(f"{title} — {desc}",
                               lambda n=title: self._on_section_action(slug, f"exit_node:{n}"))
            menu.exec(QApplication.instance().activeWindow().mapToGlobal(
                QApplication.instance().activeWindow().rect().center()))

        run_async(self.core.exit_nodes, slug, Invoker(self), on_done=done,
                  on_error=lambda exc: QMessageBox.critical(self, APP_NAME, str(exc)))

    def _open_rdp(self, ip: str) -> None:
        if is_windows():
            try:
                subprocess.Popen(["mstsc", f"/v:{ip}"])
            except OSError as exc:
                QMessageBox.critical(self, APP_NAME, f"Не удалось запустить RDP: {exc}")
            return
        for cmd in (["xfreerdp", f"/v:{ip}"], ["rdesktop", ip]):
            try:
                subprocess.Popen(cmd)
                return
            except OSError:
                continue
        QApplication.clipboard().setText(ip)
        QMessageBox.information(self, APP_NAME,
                                f"Адрес {ip} скопирован. RDP-клиент для Linux не найден "
                                "(установите freerdp2-x11 или rdesktop).")

    def _open_folder(self, ip: str) -> None:
        if is_windows():
            try:
                os.startfile(rf"\\{ip}")  # noqa: S606 — открыть сетевую папку
            except OSError as exc:
                QMessageBox.warning(self, APP_NAME, f"Не удалось открыть папку: {exc}")
            return
        import webbrowser

        webbrowser.open(f"smb://{ip}")

    def _probe_peers(self) -> None:
        if self._probing:
            return
        targets: list[tuple[str, str]] = []
        for slug in self.core.connected_slugs():
            session = self.core.sessions.get(slug)
            if session is None:
                continue
            for peer in session.peers:
                if peer.get("online") and not peer.get("is_self") and peer.get("vpn_ip"):
                    targets.append((slug, peer["vpn_ip"]))
        if not targets:
            return
        self._probing = True

        def done(slug: str, ip: str, result: dict) -> None:
            self.bridge.invoke.emit(lambda: self._apply_probe(slug, ip, result))

        def worker() -> None:
            try:
                futures = [(slug, ip, self._pool.submit(self.core.probe_peer, ip))
                           for slug, ip in targets[:64]]
                for slug, ip, future in futures:
                    try:
                        result = future.result(timeout=5)
                    except Exception:  # noqa: BLE001 — недоступный участник не ошибка
                        result = {"online": False, "rtt_ms": None, "method": ""}
                    done(slug, ip, result)
            finally:
                self._probing = False

        threading.Thread(target=worker, name="cslvpn-probe", daemon=True).start()

    def _probe_one(self, slug: str, ip: str, notify: bool = False) -> None:
        def apply(result: dict) -> None:
            self._apply_probe(slug, ip, result)
            if notify:
                self.statusBar().showMessage(
                    f"{ip}: " + (f"{result['rtt_ms']} мс ({result['method']})"
                                 if result["online"] else "не отвечает"), 5000)

        run_async(self.core.probe_peer, ip, invoker=self.invoker, on_done=apply)

    def _apply_probe(self, slug: str, ip: str, result: dict) -> None:
        section = self.sections.get(slug)
        if section is not None:
            section.set_latency(ip, result.get("rtt_ms"), bool(result.get("online")))

    # ------------------------------------------------------------------ #
    # Уведомления и завершение
    # ------------------------------------------------------------------ #
    # ------------------------------------------------------------------ #
    # Обновление клиента
    # ------------------------------------------------------------------ #
    def _check_update_bg(self) -> None:
        """Фоновая проверка версии (без всплывающих окон — только напоминание)."""
        import threading

        if dry_run():
            return

        def worker() -> None:
            info = self.core.check_update()
            self.bridge.update_info.emit(info)

        threading.Thread(target=worker, daemon=True).start()

    def _check_update_manual(self) -> None:
        """Ручная проверка из меню: показывает результат в любом случае."""
        import threading

        def worker() -> None:
            info = self.core.check_update()
            self.bridge.update_info.emit(info)
            self.bridge.invoke.emit(lambda: self._show_update_result(info))

        threading.Thread(target=worker, daemon=True).start()

    def _show_update_result(self, info) -> None:
        if info.error:
            QMessageBox.warning(self, APP_NAME, info.summary)
        elif info.available:
            self._open_update_dialog()
        else:
            QMessageBox.information(self, APP_NAME, info.summary)

    def _on_update_info(self, info) -> None:
        self._update_info = info
        if not info.available:
            self.update_pill.setVisible(False)
            return
        self.update_pill.setText(f"⬆ {info.version}")
        self.update_pill.setToolTip(f"Доступна новая версия {info.version} "
                                    f"(установлена {info.current}). Нажмите, чтобы обновить.")
        self.update_pill.setVisible(True)
        # напоминаем один раз на версию: в приложении (пилюля) и из трея
        if info.version != self.state.last_notified_version:
            self.state.last_notified_version = info.version
            self.core.save()
            self._notify("Обновление",
                         f"Вышла новая версия {info.version} — нажмите «⬆ {info.version}» "
                         "вверху окна или «Система → Проверить обновление».")
            self.log.info("gui", f"доступна новая версия клиента: {info.version}")

    def _open_update_dialog(self) -> None:
        info = self._update_info
        if info is None or not info.available:
            self._check_update_manual()
            return
        from .dialogs import UpdateDialog

        UpdateDialog(self.core, info, self).exec()

    def _on_log_sent(self, ok: bool, message: str) -> None:
        self.log.info("gui", message)
        self._notify("Диагностика", message)

    def _notify(self, title: str, text: str) -> None:
        if not self.state.notifications or self.tray is None or dry_run():
            return
        self.tray.showMessage(f"{APP_NAME}: {title}", text,
                              QSystemTrayIcon.MessageIcon.Information, 4000)

    def _save_geometry(self) -> None:
        try:
            self.state.window_geometry = bytes(self.saveGeometry().toBase64()).decode("ascii")
        except Exception:  # noqa: BLE001
            pass

    def _restore_geometry(self) -> None:
        raw = self.state.window_geometry
        if raw:
            try:
                self.restoreGeometry(QByteArray.fromBase64(raw.encode("ascii")))
            except Exception:  # noqa: BLE001
                pass

    def _enable_dark_titlebar(self) -> None:
        if not is_windows():
            return
        try:
            import ctypes

            hwnd = int(self.winId())
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, 20, ctypes.byref(ctypes.c_int(1)), ctypes.sizeof(ctypes.c_int))
        except Exception:  # noqa: BLE001 — старые сборки Windows не знают атрибут
            pass

    def _shutdown(self) -> None:
        self._really_quit = True
        self.probe_timer.stop()
        if self.service_timer is not None:
            self.service_timer.stop()
        self._save_geometry()
        self.core.save()
        self.core.shutdown()
        self._pool.shutdown(wait=False)
        if self.tray is not None:
            self.tray.hide()

    def _quit(self) -> None:
        self._shutdown()
        QApplication.quit()

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._really_quit or self.tray is None or not self.state.minimize_to_tray:
            self._shutdown()
            event.accept()
            return
        event.ignore()
        self.hide()
        if not self._tray_hint_shown:
            self._tray_hint_shown = True
            self.tray.showMessage(APP_NAME, "Клиент свёрнут в трей. Выход — через меню значка.",
                                  QSystemTrayIcon.MessageIcon.Information, 4000)


def run(setup_only: bool = False) -> None:
    tray_only = "--tray" in sys.argv[1:]
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(CLIENT_VERSION)
    app.setStyle("Fusion")
    app.setStyleSheet(STYLESHEET)
    if is_windows():
        app.setFont(QFont("Segoe UI", 10))
    from ..service_presence import use_service_ui
    if use_service_ui(is_windows(), "--experimental-service-ui" in sys.argv[1:]):
        # A registered or inaccessible service never falls back to a local core.
        # This interface is deliberately limited until full parity is available.
        from .service_window import ServiceWindow
        window = ServiceWindow()
        window.show()
        sys.exit(app.exec())
    lease = None
    if is_windows():
        from ..core_lease import CoreInUse, WindowsCoreLease
        try:
            lease = WindowsCoreLease()
        except (CoreInUse, OSError, RuntimeError):
            QMessageBox.warning(None, APP_NAME,
                                "Не удалось запустить ядро: другой экземпляр работает "
                                "или защита единственного владельца недоступна.")
            return
    try:
        window = MainWindow(setup_only=setup_only, tray_only=tray_only)
        if not (tray_only and window.tray is not None):
            window.show()
        if setup_only:
            window.raise_()
        sys.exit(app.exec())
    finally:
        if lease is not None:
            lease.close()
