"""Диалоги клиента: добавление сети, настройки, параметры сети, тест скорости."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import webbrowser
from pathlib import Path

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
                               QFileDialog, QFormLayout, QGroupBox, QHBoxLayout, QLabel, QLineEdit,
                               QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSpinBox,
                               QVBoxLayout, QWidget)

from ..api import ApiError
from ..settings import APP_NAME, CLIENT_VERSION, PROTOCOLS, data_dir, is_windows
from ..office import office_address
from ..service_pipe import get_service_preferences, set_service_preferences
from ..logs import LEVEL_NAMES
from ..tunnel import (WIREGUARD_WINDOWS_URL, dry_run, hidden_subprocess_kwargs,
                      is_admin, platform_banner,
                      protocol_label, softether_vpncmd, wireguard_exe)
from ..windows_dependencies import download_installer
from .theme import ACCENT, GREEN, RED, YELLOW


class Invoker(QObject):
    """Выполняет функцию в GUI-потоке (сигнал с очередью)."""

    invoke = Signal(object)


def run_async(fn, *args, invoker: Invoker, on_done=None, on_error=None) -> None:
    """Запускает fn(*args) в фоновом потоке; результат — в GUI-поток через invoker."""

    def worker() -> None:
        try:
            result = fn(*args)
        except Exception as exc:  # noqa: BLE001 — любая ошибка уходит в on_error
            if on_error is not None:
                invoker.invoke.emit(lambda exc=exc: on_error(exc))
            return
        if on_done is not None:
            invoker.invoke.emit(lambda result=result: on_done(result))

    threading.Thread(target=worker, daemon=True).start()


def _buttons(dialog: QDialog, ok_text: str = "ОК") -> QDialogButtonBox:
    box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
    box.button(QDialogButtonBox.StandardButton.Ok).setText(ok_text)
    box.button(QDialogButtonBox.StandardButton.Ok).setObjectName("accent")
    box.button(QDialogButtonBox.StandardButton.Cancel).setText("Отмена")
    box.accepted.connect(dialog.accept)
    box.rejected.connect(dialog.reject)
    return box


def _muted(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("muted")
    label.setWordWrap(True)
    return label


def _warn(text: str) -> QLabel:
    label = QLabel(text)
    label.setStyleSheet(f"color: {YELLOW};")
    label.setWordWrap(True)
    return label


# --------------------------------------------------------------------------- #
# Установка недостающих компонентов
# --------------------------------------------------------------------------- #
def install_wireguard(invoker: Invoker, on_done) -> None:
    def worker() -> None:
        with tempfile.TemporaryDirectory(prefix='cslvpn-installer-') as directory:
            target = download_installer('wireguard', Path(directory))
            subprocess.run(["msiexec", "/i", str(target), "/qn", "/norestart"],
                           check=True, timeout=600, **hidden_subprocess_kwargs())
        if not wireguard_exe():
            raise RuntimeError('Установка WireGuard не подтверждена')

    run_async(worker, invoker=invoker, on_done=lambda _r: on_done(None),
              on_error=on_done)


def install_softether(invoker: Invoker, on_done) -> None:
    def worker() -> None:
        with tempfile.TemporaryDirectory(prefix='cslvpn-installer-') as directory:
            target = download_installer('softether', Path(directory))
            subprocess.run([str(target)], check=True, timeout=1800)
        if not softether_vpncmd():
            raise RuntimeError('Установка SoftEther не подтверждена')

    run_async(worker, invoker=invoker, on_done=lambda _r: on_done(None),
              on_error=on_done)


def relaunch_as_admin(parent: QWidget) -> None:
    """Перезапуск клиента с правами администратора (UAC)."""
    if not is_windows():
        QMessageBox.information(parent, APP_NAME, "Запустите клиент через sudo.")
        return
    frozen = getattr(sys, "frozen", False)
    target = sys.executable if frozen else f'"{sys.executable}" -m cslvpn_client'
    params = " ".join(sys.argv[1:]) if frozen else ""
    try:
        # окно PowerShell прячем: UAC-запрос и окно клиента покажет сам
        # перезапущенный процесс — консольная обёртка не нужна.
        subprocess.Popen(["powershell", "-NoProfile", "-Command",
                          f"Start-Process -Verb RunAs -FilePath {target}"
                          + (f" -ArgumentList '{params}'" if params else "")],
                         **hidden_subprocess_kwargs())
    except Exception as exc:  # noqa: BLE001
        QMessageBox.critical(parent, APP_NAME, f"Не удалось перезапустить: {exc}")
        return
    QApplication.quit()


# --------------------------------------------------------------------------- #
# Добавление сети (мастер первого запуска)
# --------------------------------------------------------------------------- #
class AddNetworkDialog(QDialog):
    enrolled = Signal(object)

    def __init__(self, core, parent: QWidget | None = None, first_run: bool = False):
        super().__init__(parent)
        self.core = core
        self.invoker = Invoker()
        self.invoker.invoke.connect(lambda fn: fn())
        self.networks: list[dict] = []
        self._protocols: list[tuple[str, str]] = list(PROTOCOLS)
        self.setWindowTitle(f"{APP_NAME} — подключение к сети")
        self.setMinimumWidth(540)
        root = QVBoxLayout(self)
        root.setSpacing(10)
        root.addWidget(_muted("Выберите сеть из списка или создайте новую. "
                              "Список загружается с сервера."))

        form = QFormLayout()
        form.setSpacing(8)
        server_row = QHBoxLayout()
        self.server = QLineEdit(core.state.server)
        self.reload_btn = QPushButton("Обновить")
        self.reload_btn.clicked.connect(self._reload)
        server_row.addWidget(self.server, 1)
        server_row.addWidget(self.reload_btn)
        form.addRow("Сервер", server_row)

        net_row = QHBoxLayout()
        self.network = QComboBox()
        self.network.currentIndexChanged.connect(self._on_network_selected)
        self.new_btn = QPushButton("＋ Новая сеть")
        self.new_btn.clicked.connect(self._new_network)
        net_row.addWidget(self.network, 1)
        net_row.addWidget(self.new_btn)
        form.addRow("Сеть", net_row)
        self.hint = _muted("")
        form.addRow("", self.hint)

        pwd_row = QHBoxLayout()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.show_pwd = QCheckBox("показать")
        self.show_pwd.toggled.connect(lambda on: self.password.setEchoMode(
            QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password))
        pwd_row.addWidget(self.password, 1)
        pwd_row.addWidget(self.show_pwd)
        form.addRow("Мастер-пароль сети", pwd_row)

        self.token = QLineEdit(core.state.invite_token)
        form.addRow("Код приглашения", self.token)
        self.protocol = QComboBox()
        for key, label in PROTOCOLS:
            self.protocol.addItem(label, key)
        form.addRow("Протокол", self.protocol)
        self.email = QLineEdit(core.state.email)
        form.addRow("E-mail (необязательно)", self.email)
        root.addLayout(form)

        self.env_box = QVBoxLayout()
        self.env_box.setSpacing(4)
        root.addLayout(self.env_box)
        self._refresh_env()

        self.status = _muted("Готово к работе" if dry_run() else "")
        root.addWidget(self.status)
        buttons = _buttons(self, "Зарегистрировать")
        self.ok = buttons.button(QDialogButtonBox.StandardButton.Ok)
        root.addWidget(buttons)
        self._reload()

    # ------------------------------------------------------------------ #
    def _refresh_env(self) -> None:
        while self.env_box.count():
            item = self.env_box.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
            elif item.layout() is not None:
                while item.layout().count():
                    sub = item.layout().takeAt(0)
                    if sub.widget() is not None:
                        sub.widget().deleteLater()
        if dry_run():
            self.env_box.addWidget(_muted("Режим проверки (CSLVPN_DRY_RUN=1): туннель не поднимается."))
            return
        if not is_admin():
            row = QHBoxLayout()
            row.addWidget(_warn("⚠ Нужны права администратора — иначе туннель не создастся."), 1)
            btn = QPushButton("Перезапустить от администратора")
            btn.clicked.connect(lambda: relaunch_as_admin(self))
            row.addWidget(btn)
            self.env_box.addLayout(row)
        if is_windows() and not wireguard_exe():
            row = QHBoxLayout()
            row.addWidget(_warn("⚠ WireGuard for Windows не найден (нужен для протокола WireGuard)."), 1)
            install = QPushButton("Установить")
            install.clicked.connect(self._install_wireguard)
            site = QPushButton("Сайт")
            site.clicked.connect(lambda: webbrowser.open(WIREGUARD_WINDOWS_URL))
            row.addWidget(install)
            row.addWidget(site)
            self.env_box.addLayout(row)
        if is_windows() and not softether_vpncmd():
            row = QHBoxLayout()
            row.addWidget(_warn("⚠ SoftEther VPN Client не найден (нужен для SSTP/SE-UDP/OpenVPN; "
                                "L2TP/WireGuard работают без него)."), 1)
            install = QPushButton("Установить")
            install.clicked.connect(self._install_softether)
            row.addWidget(install)
            self.env_box.addLayout(row)

    def _install_wireguard(self) -> None:
        self.status.setText("Скачиваю WireGuard (около 10 МБ) и устанавливаю…")
        install_wireguard(self.invoker, self._after_install("WireGuard установлен"))

    def _install_softether(self) -> None:
        if not is_admin():
            QMessageBox.warning(self, APP_NAME, "Для установки нужны права администратора — "
                                                "перезапустите клиент от имени администратора.")
            return
        self.status.setText("Скачиваю SoftEther VPN Client (~56 МБ) и запускаю мастер установки…")
        install_softether(self.invoker, self._after_install("SoftEther VPN Client установлен"))

    def _after_install(self, message: str):
        def done(error) -> None:
            if error is not None:
                self.status.setText(f"Не удалось установить: {error}")
            else:
                self.status.setText(message)
            self._refresh_env()

        return done

    # ------------------------------------------------------------------ #
    def _reload(self) -> None:
        self.core.set_server(self.server.text().strip())
        self.status.setText("Загружаю список сетей…")
        self.reload_btn.setEnabled(False)
        run_async(self.core.load_networks, invoker=self.invoker,
                  on_done=self._on_networks, on_error=self._on_error)

    def _on_error(self, exc) -> None:
        self.reload_btn.setEnabled(True)
        self.status.setText(f"Ошибка: {exc}")

    def _on_networks(self, nets: list[dict]) -> None:
        self.reload_btn.setEnabled(True)
        self.networks = nets
        self.network.blockSignals(True)
        self.network.clear()
        for n in nets:
            lock = "🔒 " if n.get("requires_password") else ""
            self.network.addItem(f"{lock}{n['name']}  ·  {n['cidr']}  ·  устройств: {n['members']}")
        self.network.blockSignals(False)
        if nets:
            self._on_network_selected(0)
        self.status.setText(f"Доступно сетей: {len(nets)}" if nets else "На сервере нет доступных сетей")

    def _on_network_selected(self, index: int) -> None:
        if not 0 <= index < len(self.networks):
            return
        net = self.networks[index]
        text = (f"{net.get('description') or ''}  ·  протоколы: {len(net['protocols'])}  ·  "
                f"онлайн: {net.get('online', 0)}")
        if net.get("requires_password"):
            text += f"  ·  пароль сети: {net.get('password_hint') or 'у администратора'}"
        self.hint.setText(text.strip(" ·"))
        available = [p for p in PROTOCOLS if p[0] in net["protocols"]]
        if available:
            self._protocols = available
            self.protocol.clear()
            for key, label in available:
                self.protocol.addItem(label, key)

    def _new_network(self) -> None:
        dialog = NewNetworkDialog(self.core, self.email.text().strip(), self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self._reload()

    def _selected(self) -> dict | None:
        index = self.network.currentIndex()
        return self.networks[index] if 0 <= index < len(self.networks) else None

    def accept(self) -> None:
        net = self._selected()
        if net is None:
            QMessageBox.warning(self, APP_NAME, "Выберите сеть из списка")
            return
        protocol = self.protocol.currentData() or "wireguard"
        token = self.token.text().strip()
        password = self.password.text()
        email = self.email.text().strip()
        self.ok.setEnabled(False)
        self.status.setText("Регистрирую устройство на сервере…")

        def done(result: dict) -> None:
            self.ok.setEnabled(True)
            self.status.setText(f"Готово: {result['network']['name']} · {result['vpn_ip']}")
            self.enrolled.emit(result)
            super(AddNetworkDialog, self).accept()

        run_async(self.core.enroll, net["slug"], protocol, token, email, password,
                  invoker=self.invoker, on_done=done, on_error=self._on_error)


class NewNetworkDialog(QDialog):
    """Заявка на создание новой сети (одобряет администратор)."""

    def __init__(self, core, email: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.core = core
        self.invoker = Invoker()
        self.invoker.invoke.connect(lambda fn: fn())
        self.setWindowTitle("Новая сеть")
        self.setMinimumWidth(460)
        root = QVBoxLayout(self)
        root.addWidget(_muted("Заявка уходит администратору CSL-VPN; после одобрения сеть появится "
                              "в списке, а вам выдадут код приглашения."))
        form = QFormLayout()
        self.name = QLineEdit()
        self.cidr = QLineEdit("10.100.0.0/24")
        self.description = QLineEdit()
        self.email = QLineEdit(email)
        form.addRow("Название сети", self.name)
        form.addRow("Подсеть IPv4", self.cidr)
        form.addRow("Назначение", self.description)
        form.addRow("Контактный e-mail", self.email)
        root.addLayout(form)
        self.status = _muted("")
        root.addWidget(self.status)
        root.addWidget(_buttons(self, "Отправить заявку"))

    def accept(self) -> None:
        values = (self.name.text().strip(), self.cidr.text().strip(),
                  self.description.text().strip(), self.email.text().strip())
        if not values[0] or not values[1]:
            QMessageBox.warning(self, APP_NAME, "Заполните название и подсеть")
            return

        def done(result: dict) -> None:
            QMessageBox.information(self, APP_NAME, result.get("message", "Заявка отправлена"))
            super(NewNetworkDialog, self).accept()

        def failed(exc) -> None:
            self.status.setText(f"Ошибка: {exc}")

        self.status.setText("Отправляю заявку…")
        run_async(self.core.request_network, *values, invoker=self.invoker,
                  on_done=done, on_error=failed)


# --------------------------------------------------------------------------- #
# Настройки
# --------------------------------------------------------------------------- #
class SettingsDialog(QDialog):
    def __init__(self, core, parent: QWidget | None = None):
        super().__init__(parent)
        self.core = core
        self.invoker = Invoker()
        self.invoker.invoke.connect(lambda fn: fn())
        state = core.state
        self.setWindowTitle(f"{APP_NAME} — настройки")
        self.setMinimumWidth(520)
        root = QVBoxLayout(self)
        root.setSpacing(10)

        general = QGroupBox("Общие")
        form = QFormLayout(general)
        self.server = QLineEdit(state.server)
        form.addRow("Сервер", self.server)
        self.interval = QSpinBox()
        self.interval.setRange(5, 300)
        self.interval.setSuffix(" с")
        self.interval.setValue(state.peers_interval)
        form.addRow("Обновлять список участников", self.interval)
        root.addWidget(general)

        logs = QGroupBox("Журнал")
        logs_layout = QVBoxLayout(logs)
        self.debug = QCheckBox("Debug mode — показывать панель логов и писать журнал в файл")
        self.debug.setChecked(state.debug_mode)
        logs_layout.addWidget(self.debug)
        level_row = QHBoxLayout()
        level_row.addWidget(QLabel("Уровень детализации:"))
        self.level = QComboBox()
        self.level.addItems(list(LEVEL_NAMES))
        self.level.setCurrentText(state.log_level)
        self.level.setToolTip("TRACE — максимум деталей (команды, ответы API),\n"
                              "ERROR — только ошибки. Влияет на файл и отправку на сервер.")
        level_row.addWidget(self.level)
        level_row.addStretch(1)
        logs_layout.addLayout(level_row)
        row = QHBoxLayout()
        open_dir = QPushButton("Открыть папку журнала")
        open_dir.clicked.connect(self._open_log_dir)
        export = QPushButton("Экспорт журнала…")
        export.clicked.connect(self._export)
        send = QPushButton("Отправить журнал на сервер")
        send.setToolTip("Журнал (без паролей и токенов) уйдёт на сервер и появится\n"
                        "в панели администратора: Устройства → <это устройство> → Журналы.")
        send.clicked.connect(self._send_log)
        row.addWidget(open_dir)
        row.addWidget(export)
        row.addWidget(send)
        row.addStretch(1)
        logs_layout.addLayout(row)
        root.addWidget(logs)

        update_box = QGroupBox("Обновление")
        update_layout = QVBoxLayout(update_box)
        row = QHBoxLayout()
        row.addWidget(QLabel(f"Текущая версия: <b>{CLIENT_VERSION}</b>"))
        self.update_status = QLabel("")
        self.update_status.setObjectName("muted")
        row.addWidget(self.update_status, 1)
        check = QPushButton("Проверить обновление")
        check.clicked.connect(lambda: self._check_update(check))
        row.addWidget(check)
        self.update_btn = QPushButton("Скачать и обновить")
        self.update_btn.setObjectName("accent")
        self.update_btn.setVisible(False)
        self.update_btn.clicked.connect(self._run_update)
        row.addWidget(self.update_btn)
        update_layout.addLayout(row)
        self._update_info = None
        root.addWidget(update_box)

        behavior = QGroupBox("Поведение")
        behavior_layout = QVBoxLayout(behavior)
        self.auto_connect = QCheckBox("Подключать сети при старте клиента")
        self.auto_connect.setChecked(state.auto_connect)
        self.auto_reconnect = QCheckBox("Автоматически переподключаться при обрыве связи")
        self.auto_reconnect.setChecked(state.auto_reconnect)
        self.tray = QCheckBox("Сворачивать в трей вместо закрытия окна")
        self.tray.setChecked(state.minimize_to_tray)
        self.notify = QCheckBox("Показывать уведомления в трее")
        self.notify.setChecked(state.notifications)
        self._initial_service_preferences = {"minimize_to_tray": state.minimize_to_tray,
                                             "notifications": state.notifications}
        self.speedtest = QCheckBox("Принимать тесты скорости от участников сети")
        self.speedtest.setChecked(state.speedtest_enabled)
        for box in (self.auto_connect, self.auto_reconnect, self.tray, self.notify, self.speedtest):
            behavior_layout.addWidget(box)
        root.addWidget(behavior)
        root.addWidget(_buttons(self, "Сохранить"))

    def _log_dir(self) -> Path:
        return data_dir() / "logs"

    def _open_log_dir(self) -> None:
        path = self._log_dir()
        path.mkdir(parents=True, exist_ok=True)
        if is_windows():
            os.startfile(str(path))  # noqa: S606 — открыть папку в проводнике
        else:
            webbrowser.open(path.as_uri())

    def _export(self) -> None:
        name, _ = QFileDialog.getSaveFileName(self, "Экспорт журнала", "cslvpn-log.txt",
                                              "Текст (*.txt)")
        if not name:
            return
        try:
            self.core.log.export(Path(name))
        except OSError as exc:
            QMessageBox.critical(self, APP_NAME, f"Не удалось сохранить: {exc}")
            return
        QMessageBox.information(self, APP_NAME, f"Журнал сохранён: {name}")

    def _send_log(self) -> None:
        btn = self.sender()
        if btn is not None:
            btn.setEnabled(False)
            btn.setText("Отправка…")

        def done(ok, message):
            if btn is not None:
                btn.setEnabled(True)
                btn.setText("Отправить журнал на сервер")
            (QMessageBox.information if ok else QMessageBox.warning)(
                self, APP_NAME, message)

        def worker():
            try:
                result = self.core.upload_logs(reason="manual")
                return True, (f"Журнал отправлен ({result.get('stored_bytes', 0)} байт).\n"
                              "Администратор увидит его на странице устройства в панели.")
            except ApiError as exc:
                return False, str(exc)

        run_async(worker, invoker=self.invoker, on_done=lambda r: done(*r),
                  on_error=lambda e: done(False, str(e)))

    def _check_update(self, btn) -> None:
        btn.setEnabled(False)
        self.update_status.setText("Проверяю…")
        self.update_btn.setVisible(False)

        def done(info):
            btn.setEnabled(True)
            self._update_info = info
            self.update_status.setText(info.summary)
            if info.available and info.url:
                self.update_btn.setText(f"Скачать и обновить до {info.version}")
                self.update_btn.setVisible(True)

        def failed(exc):
            btn.setEnabled(True)
            self.update_status.setText(f"Ошибка проверки: {exc}")

        run_async(self.core.check_update, invoker=self.invoker, on_done=done, on_error=failed)

    def _run_update(self) -> None:
        info = self._update_info
        if info is None or not info.url:
            return
        dialog = UpdateDialog(self.core, info, self)
        dialog.exec()

    def accept(self) -> None:
        if os.getenv("CSLVPN_EXPERIMENTAL_SERVICE") == "1":
            current = {"notifications": self.notify.isChecked(),
                       "minimize_to_tray": self.tray.isChecked()}
            changes = {key: value for key, value in current.items()
                       if self._initial_service_preferences.get(key) != value}
            self.setEnabled(False)

            def done(saved):
                self.setEnabled(True)
                parent = self.parent()
                if parent is not None and hasattr(parent, "_service_preferences_changed"):
                    parent._service_preferences_changed(saved)
                self._accept_settings(saved)

            def failed(_exc):
                self.setEnabled(True)
                QMessageBox.warning(self, APP_NAME,
                                    "Служба недоступна: настройки не сохранены. "
                                    "Проверьте службу и права администратора.")

            if changes:
                run_async(set_service_preferences, changes, invoker=self.invoker,
                          on_done=done, on_error=failed)
            else:
                run_async(get_service_preferences, invoker=self.invoker,
                          on_done=done, on_error=failed)
            return
        self._accept_settings()

    def _accept_settings(self, service_preferences=None) -> None:
        state = self.core.state
        self.core.set_server(self.server.text().strip() or state.server)
        state.debug_mode = self.debug.isChecked()
        state.log_level = self.level.currentText()
        self.core.log.set_level(state.log_level)
        state.auto_connect = self.auto_connect.isChecked()
        state.auto_reconnect = self.auto_reconnect.isChecked()
        state.minimize_to_tray = (service_preferences["minimize_to_tray"]
                                  if service_preferences is not None else self.tray.isChecked())
        state.notifications = (service_preferences["notifications"]
                               if service_preferences is not None else self.notify.isChecked())
        state.speedtest_enabled = self.speedtest.isChecked()
        state.peers_interval = self.interval.value()
        self.core.save()
        super().accept()


# --------------------------------------------------------------------------- #
# Параметры сети
# --------------------------------------------------------------------------- #
class NetworkDialog(QDialog):
    changed = Signal()

    def __init__(self, core, slug: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.core = core
        self.slug = slug
        self.invoker = Invoker()
        self.invoker.invoke.connect(lambda fn: fn())
        profile = core.state.networks[slug]
        self.setWindowTitle(f"Сеть «{profile.name}»")
        self.setMinimumWidth(480)
        root = QVBoxLayout(self)
        root.setSpacing(10)

        info = QFormLayout()
        info.addRow("Адрес в сети", QLabel(profile.vpn_ip or "—"))
        info.addRow("Подсеть", QLabel(profile.network_cidr or "—"))
        info.addRow("Участник №", QLabel(str(profile.member_id or "—")))
        info.addRow("Профили", QLabel(", ".join(profile.configs.keys()) or "—"))
        root.addLayout(info)

        proto_box = QGroupBox("Протокол")
        proto_layout = QVBoxLayout(proto_box)
        self.protocol = QComboBox()
        available = [p for p in PROTOCOLS if p[0] in profile.configs] or list(PROTOCOLS)
        for key, label in available:
            self.protocol.addItem(label, key)
        index = self.protocol.findData(profile.protocol)
        if index >= 0:
            self.protocol.setCurrentIndex(index)
        row = QHBoxLayout()
        apply_btn = QPushButton("Применить")
        apply_btn.setObjectName("accent")
        apply_btn.clicked.connect(self._apply_protocol)
        row.addWidget(self.protocol, 1)
        row.addWidget(apply_btn)
        proto_layout.addLayout(row)
        proto_layout.addWidget(_muted("Если сеть подключена, клиент переподключится с новым протоколом."))
        self.auto = QCheckBox("Подключать эту сеть при старте клиента")
        self.auto.setChecked(profile.auto_connect)
        self.auto.toggled.connect(self._auto_changed)
        proto_layout.addWidget(self.auto)
        root.addWidget(proto_box)

        office = QGroupBox("Подключение из офиса")
        office_layout = QVBoxLayout(office)
        self.office_mode = QCheckBox("В офисе — использовать внутренний адрес сервера")
        self.office_mode.setChecked(profile.office_mode)
        office_layout.addWidget(self.office_mode)
        office_row = QHBoxLayout()
        office_row.addWidget(QLabel("IPv4 сервера:"))
        self.office_host = QLineEdit(profile.office_host)
        self.office_host.setPlaceholderText("10.254.100.252")
        self.office_host.setEnabled(profile.office_mode)
        self.office_mode.toggled.connect(self.office_host.setEnabled)
        office_row.addWidget(self.office_host, 1)
        self.office_apply = QPushButton("Применить")
        self.office_apply.clicked.connect(self._apply_office)
        office_row.addWidget(self.office_apply)
        office_layout.addLayout(office_row)
        office_layout.addWidget(_muted(
            "Только для WireGuard, этой сети и этого устройства. Маршрут VPN к подсети "
            "с внутренним адресом исключается — эта подсеть доступна напрямую. "
            "Вне офиса выключите режим. При применении сеть переподключится."))
        root.addWidget(office)

        tools = QGroupBox("Инструменты")
        tools_layout = QHBoxLayout(tools)
        speed = QPushButton("Тест скорости до сервера")
        speed.clicked.connect(self._speedtest)
        l2tp = QPushButton("L2TP/IPsec")
        l2tp.clicked.connect(self._l2tp)
        android = QPushButton("Android")
        android.clicked.connect(self._android)
        for btn in (speed, l2tp, android):
            tools_layout.addWidget(btn)
        root.addWidget(tools)

        self.status = _muted("")
        root.addWidget(self.status)
        bottom = QHBoxLayout()
        remove = QPushButton("Удалить сеть…")
        remove.setObjectName("danger")
        remove.clicked.connect(self._remove)
        close = QPushButton("Закрыть")
        close.clicked.connect(self.accept)
        bottom.addWidget(remove)
        bottom.addStretch(1)
        bottom.addWidget(close)
        root.addLayout(bottom)

    # ------------------------------------------------------------------ #
    def _auto_changed(self, value: bool) -> None:
        self.core.state.networks[self.slug].auto_connect = value
        self.core.save()
        self.changed.emit()

    def _apply_office(self) -> None:
        profile = self.core.state.networks[self.slug]
        enabled = self.office_mode.isChecked()
        host = self.office_host.text().strip()
        if enabled:
            try:
                host = str(office_address(host))
            except ValueError as exc:
                self.status.setText(f"Режим офиса: {exc}")
                return
        if enabled == profile.office_mode and (not enabled or host == profile.office_host):
            return
        profile.office_mode = enabled
        if host:
            profile.office_host = host
        self.core.save()
        self.changed.emit()
        label = "включён" if enabled else "выключен"
        if not self.core.is_connected(self.slug):
            self.status.setText(f"Режим офиса {label}; настройки сохранены.")
            return
        self.office_apply.setEnabled(False)
        self.status.setText(f"Режим офиса {label}. Переподключение…")

        def reconnect():
            self.core.disconnect(self.slug)
            return self.core.connect(self.slug, reconnect=True)

        def done(status):
            self.office_apply.setEnabled(True)
            self.status.setText(status.text)

        def failed(exc):
            self.office_apply.setEnabled(True)
            self.status.setText(f"Ошибка переподключения: {exc}")

        run_async(reconnect, invoker=self.invoker, on_done=done, on_error=failed)

    def _apply_protocol(self) -> None:
        protocol = self.protocol.currentData()
        profile = self.core.state.networks[self.slug]
        if not protocol or protocol == profile.protocol:
            return
        profile.protocol = protocol
        self.core.save()
        self.changed.emit()
        if self.core.is_connected(self.slug):
            self.status.setText(f"Переподключаюсь через {protocol_label(protocol)}…")

            def done(status) -> None:
                self.status.setText(status.text)

            run_async(self.core.connect, self.slug, True, invoker=self.invoker,
                      on_done=done, on_error=lambda exc: self.status.setText(f"Ошибка: {exc}"))
        else:
            self.status.setText(f"Протокол переключён на {protocol_label(protocol)}.")

    def _speedtest(self) -> None:
        dialog = SpeedTestDialog(self.core, self.slug, parent=self)
        dialog.exec()

    def _l2tp(self) -> None:
        L2tpDialog(self.core, self.slug, self).exec()

    def _android(self) -> None:
        AndroidDialog(self.core, self.slug, self).exec()

    def _remove(self) -> None:
        profile = self.core.state.networks[self.slug]
        answer = QMessageBox.question(
            self, APP_NAME,
            f"Удалить сеть «{profile.name}» с этого устройства?\n"
            "Туннель будет отключён, профиль и токен удалены. На сервере устройство "
            "останется зарегистрированным.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.core.remove_network(self.slug)
        self.changed.emit()
        super().accept()


# --------------------------------------------------------------------------- #
# Тест скорости
# --------------------------------------------------------------------------- #
class SpeedTestDialog(QDialog):
    progress = Signal(str, int, int)
    finished = Signal(object)

    def __init__(self, core, slug: str, peer_ip: str = "", peer_name: str = "",
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.core = core
        self.slug = slug
        self.peer_ip = peer_ip
        profile = core.state.networks.get(slug)
        self.setWindowTitle("Тест скорости")
        self.setMinimumWidth(440)
        root = QVBoxLayout(self)
        root.setSpacing(10)
        if peer_ip:
            title = f"До участника: {peer_name or peer_ip} ({peer_ip})"
        else:
            title = f"До сервера сети «{profile.name if profile else slug}»"
        root.addWidget(QLabel(title))
        root.addWidget(_muted("Замер идёт внутри туннеля: трафик не выходит в интернет."))
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        root.addWidget(self.bar)
        self.phase = _muted("")
        root.addWidget(self.phase)
        self.result = QLabel("")
        self.result.setTextFormat(Qt.TextFormat.RichText)
        self.result.setWordWrap(True)
        root.addWidget(self.result)
        row = QHBoxLayout()
        self.run_btn = QPushButton("Запустить")
        self.run_btn.setObjectName("accent")
        self.run_btn.clicked.connect(self._run)
        close = QPushButton("Закрыть")
        close.clicked.connect(self.accept)
        row.addStretch(1)
        row.addWidget(self.run_btn)
        row.addWidget(close)
        root.addLayout(row)
        self.progress.connect(self._on_progress)
        self.finished.connect(self._on_finished)
        if not core.is_connected(slug):
            self.run_btn.setEnabled(False)
            self.phase.setText("Сначала подключитесь к этой сети.")
        elif not peer_ip and not (profile and profile.speedtest_url):
            self.run_btn.setEnabled(False)
            self.phase.setText("Сервер не сообщил адрес панели внутри туннеля — "
                               "обновите профиль (переподключитесь).")

    def _run(self) -> None:
        self.run_btn.setEnabled(False)
        self.result.setText("")
        self.phase.setText("Замер задержки…")
        self.bar.setValue(0)
        core, slug, peer = self.core, self.slug, self.peer_ip

        def report(kind: str, done: int, total: int) -> None:
            self.progress.emit(kind, done, total)

        def worker() -> None:
            if peer:
                result = core.peer_speedtest(peer, report)
            else:
                result = core.server_speedtest(slug, report)
            self.finished.emit(result)

        threading.Thread(target=worker, daemon=True).start()

    def _on_progress(self, kind: str, done: int, total: int) -> None:
        self.bar.setMaximum(max(1, total))
        self.bar.setValue(done)
        self.phase.setText("Приём…" if kind == "down" else "Отдача…")

    def _on_finished(self, result) -> None:
        self.run_btn.setEnabled(True)
        self.bar.setValue(self.bar.maximum())
        if result.error:
            self.phase.setText("")
            self.result.setText(f"<span style='color:{RED}'>{result.error}</span>")
            return
        self.phase.setText(f"Готово за {result.seconds:.1f} с")
        self.result.setText(
            f"<b>Задержка:</b> {result.ping_ms} мс &nbsp; (джиттер {result.jitter_ms} мс)<br>"
            f"<b>Приём:</b> <span style='color:{GREEN}'>{result.download_mbps} Мбит/с</span><br>"
            f"<b>Отдача:</b> <span style='color:{ACCENT}'>{result.upload_mbps} Мбит/с</span>")


# --------------------------------------------------------------------------- #
# L2TP/IPsec и Android
# --------------------------------------------------------------------------- #
class L2tpDialog(QDialog):
    def __init__(self, core, slug: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.core = core
        self.slug = slug
        self.invoker = Invoker()
        self.invoker.invoke.connect(lambda fn: fn())
        self.setWindowTitle("L2TP/IPsec для системного VPN")
        self.setMinimumWidth(520)
        root = QVBoxLayout(self)
        root.addWidget(_muted("Windows 10/11/Server: Параметры → Сеть → VPN → Добавить → "
                              "L2TP/IPsec с предварительным ключом (PSK). Кнопка «Подключить» "
                              "создаст подключение сама (нужны права администратора)."))
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        root.addWidget(self.text)
        self.status = _muted("")
        root.addWidget(self.status)
        row = QHBoxLayout()
        copy_btn = QPushButton("Скопировать")
        copy_btn.clicked.connect(self._copy)
        connect_btn = QPushButton("Подключить системным VPN")
        connect_btn.setObjectName("accent")
        connect_btn.clicked.connect(self._connect_native)
        close = QPushButton("Закрыть")
        close.clicked.connect(self.accept)
        row.addWidget(copy_btn)
        row.addWidget(connect_btn)
        row.addStretch(1)
        row.addWidget(close)
        root.addLayout(row)
        self._rows: list[tuple[str, str]] = []
        run_async(core.l2tp_params, slug, invoker=self.invoker, on_done=self._fill,
                  on_error=lambda exc: self.status.setText(f"Ошибка: {exc}"))

    def _fill(self, data: dict) -> None:
        self._rows = [("Сервер", data["server"]), ("Пользователь", data["username"]),
                      ("Пароль", data["password"]), ("IPsec PSK", data["psk"]),
                      ("Подсеть сети", data["cidr"])]
        self.text.setPlainText("\n".join(f"{k}: {v or '—'}" for k, v in self._rows))
        self._protocol = data["protocol"]

    def _copy(self) -> None:
        QApplication.clipboard().setText("\n".join(f"{k}: {v}" for k, v in self._rows if v))
        self.status.setText("Параметры скопированы в буфер обмена.")

    def _connect_native(self) -> None:
        profile = self.core.state.networks[self.slug]
        profile.protocol = getattr(self, "_protocol", "l2tp-ipsec")
        self.core.save()
        self.status.setText("Подключаю…")

        def done(status) -> None:
            self.status.setText(status.text + (f" · {status.detail}" if status.detail else ""))

        run_async(self.core.connect, self.slug, invoker=self.invoker, on_done=done,
                  on_error=lambda exc: self.status.setText(f"Ошибка: {exc}"))


class AndroidDialog(QDialog):
    def __init__(self, core, slug: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.core = core
        self.slug = slug
        self.invoker = Invoker()
        self.invoker.invoke.connect(lambda fn: fn())
        self.setWindowTitle("Android · параметры подключения")
        self.resize(560, 480)
        root = QVBoxLayout(self)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        root.addWidget(self.text)
        self.status = _muted("")
        root.addWidget(self.status)
        row = QHBoxLayout()
        refresh = QPushButton("Обновить")
        refresh.clicked.connect(self._fill)
        export = QPushButton("Выгрузить .conf и параметры")
        export.setObjectName("accent")
        export.clicked.connect(self._export)
        close = QPushButton("Закрыть")
        close.clicked.connect(self.accept)
        row.addWidget(refresh)
        row.addWidget(export)
        row.addStretch(1)
        row.addWidget(close)
        root.addLayout(row)
        self._fill()

    def _fill(self) -> None:
        run_async(self.core.android_provisioning, self.slug, invoker=self.invoker,
                  on_done=self._show, on_error=lambda exc: self.text.setPlainText(f"Ошибка: {exc}"))

    def _show(self, data: dict) -> None:
        lines = ["Способы подключения Android:", ""]
        for key, p in data.get("protocols", {}).items():
            lines.append(f"[{p.get('label', key)}]")
            for field in ("host", "port", "username", "password", "psk", "type", "note"):
                if p.get(field):
                    lines.append(f"  {field}: {p[field]}")
            lines.append("")
        lines.append("WireGuard: импортируйте .conf или отсканируйте QR в панели "
                     f"({data.get('network', {}).get('name', '')}).")
        self.text.setPlainText("\n".join(lines))

    def _export(self) -> None:
        def done(written: dict) -> None:
            self.status.setText("Файлы: " + "; ".join(written.values()))

        run_async(self.core.export_android, None, self.slug, invoker=self.invoker, on_done=done,
                  on_error=lambda exc: self.status.setText(f"Ошибка: {exc}"))


class AboutDialog(QDialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle(f"О программе {APP_NAME}")
        self.setMinimumWidth(420)
        root = QVBoxLayout(self)
        title = QLabel(APP_NAME)
        title.setObjectName("title")
        root.addWidget(title)
        root.addWidget(_muted(f"Версия клиента {CLIENT_VERSION}\n{platform_banner()}\n"
                              f"Профили: {data_dir()}"))
        root.addWidget(_muted("Протоколы: " + ", ".join(protocol_label(k) for k, _ in PROTOCOLS)))
        box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok)
        box.button(QDialogButtonBox.StandardButton.Ok).setText("Закрыть")
        box.accepted.connect(self.accept)
        root.addWidget(box)


class UpdateDialog(QDialog):
    """Скачивание и установка новой версии клиента.

    Windows: качает Setup.exe по постоянной ссылке и запускает мастер —
    приложение закрывается, установщик обновляет его. Linux: пакет качается
    и открывается папка с ним (установка штатным apt/dnf).
    """

    def __init__(self, core, info, parent: QWidget | None = None):
        super().__init__(parent)
        self.core = core
        self.info = info
        self.invoker = Invoker()
        self.invoker.invoke.connect(lambda fn: fn())
        self._path: Path | None = None
        self.setWindowTitle(f"{APP_NAME} — обновление")
        self.setMinimumWidth(460)
        root = QVBoxLayout(self)
        root.setSpacing(10)
        title = QLabel(f"<b>{info.current}</b> → <b style='color:{GREEN}'>{info.version}</b>")
        root.addWidget(title)
        if info.size:
            root.addWidget(_muted(f"Размер загрузки: ~{info.size / 1048576:.0f} МБ"))
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setVisible(False)
        root.addWidget(self.progress)
        self.status = _muted("Установщик будет скачан с сервера и запущен: "
                             "приложение закроется, мастер проведёт обновление.")
        self.status.setWordWrap(True)
        root.addWidget(self.status)
        box = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.go = QPushButton("Скачать и обновить")
        self.go.setObjectName("accent")
        self.go.clicked.connect(self._step)
        box.addButton(self.go, QDialogButtonBox.ButtonRole.AcceptRole)
        box.button(QDialogButtonBox.StandardButton.Cancel).setText("Отмена")
        box.rejected.connect(self.reject)
        root.addWidget(box)

    def _step(self) -> None:
        if self._path is None:
            self._start_download()
        else:
            self._install()

    def _start_download(self) -> None:
        self.go.setEnabled(False)
        self.progress.setVisible(True)
        self.progress.setRange(0, 0)  # прогресс неизвестен → «змейка»
        self.status.setText("Скачиваю установщик…")

        def progress(done: int, total: int) -> None:
            if total > 0:
                self.invoker.invoke.emit(lambda: self._progress(done, total))

        def worker() -> Path:
            from ..updater import download

            return download(self.info.url, progress=progress)

        run_async(worker, invoker=self.invoker, on_done=self._downloaded, on_error=self._failed)

    def _progress(self, done: int, total: int) -> None:
        if self.progress.maximum() == 0:
            self.progress.setRange(0, 100)
        self.progress.setValue(min(100, int(done * 100 / total)))
        self.status.setText(f"Скачиваю установщик… {done / 1048576:.0f} / {total / 1048576:.0f} МБ")

    def _failed(self, exc: Exception) -> None:
        self.progress.setVisible(False)
        self.status.setText(f"Не удалось скачать: {exc}")
        self.go.setEnabled(True)

    def _downloaded(self, path: Path) -> None:
        self._path = path
        self.progress.setRange(0, 100)
        self.progress.setValue(100)
        if is_windows():
            self.status.setText(f"Скачано: {path}\nЗапустится мастер установки — "
                                "приложение закроется.")
            self.go.setText("Запустить установщик и выйти")
        else:
            self.status.setText(f"Пакет скачан: {path}\n"
                                f"Установите: sudo apt install {path.name} "
                                "(для Rocky: sudo dnf install)")
            self.go.setText("Открыть папку с пакетом")
        self.go.setEnabled(True)

    def _install(self) -> None:
        from ..updater import launch_installer

        try:
            launch_installer(self._path)
        except OSError as exc:
            self.status.setText(f"Не удалось запустить установщик: {exc}")
            return
        if is_windows():
            window = self.parent()
            if hasattr(window, "_really_quit"):
                window._really_quit = True  # выход без сворачивания в трей
            QApplication.quit()
        else:
            self.accept()
