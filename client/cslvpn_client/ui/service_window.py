"""Experimental service-backed GUI that never constructs a local ClientCore.

Service operations remain limited and fail closed when unavailable. The
registration dialog is an interface to the existing journalled operation, not
a guarantee of VPN connectivity or automatic recovery after an uncertain POST.
"""
from __future__ import annotations

import time

from PySide6.QtCore import QIODevice, QSaveFile, QTimer, Qt
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QHBoxLayout, QLabel,
                               QLineEdit, QMenu, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea,
                               QSystemTrayIcon, QVBoxLayout, QWidget)

from ..portable_preferences import decode_preferences, encode_preferences
from ..resource_check import check_tcp_resource
from ..service_diagnostics import diagnostic_report
from ..service_history import SessionHistory
from ..service_preferences import validate as validate_preferences
from ..service_tray_status import tray_summary
from ..service_pipe import (get_service_app_settings, query_application_snapshot,
                            set_service_preferences,
                            set_service_app_settings, set_service_network_auto_connect,
                            start_service_discovery, service_discovery_status,
                            get_service_server, set_service_server, set_service_network_office,
                            set_service_network_protocol, remove_service_inactive_network, query_status,
                            set_service_tunnel_desired,
                            start_service_enrollment, service_enrollment_status,
                            service_enrollment_recovery, acknowledge_service_saved_enrollment)
from ..settings import PROTOCOLS
from .dialogs import Invoker, run_async


class ServiceWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('CSL-VPN — экспериментальная служба')
        self.resize(560, 400)
        self._closed = False
        self._baseline = None
        self._network_controls = {}
        self._protocol_controls = {}
        self._office_controls = {}
        self._office_baselines = {}
        self._remove_controls = {}
        self._remove_supported = False
        self._tunnel_supported = False
        self._tunnel_controls = {}
        self._polling_tunnels = False
        self._diagnosing = False
        self._checking_resource = False
        self._busy = False
        self._preferences = None
        self._tray_category = None
        self._history = SessionHistory()
        self._last_notification = None
        self._really_quit = False
        self.tray = None
        self._server_change_allowed = False
        self._service_server = None
        self._enrollment_supported = False
        self._enrollment_clear = False
        self._enrollment_saved = False
        self._registration_succeeded = False
        self._discovered = {}
        self._discovery_completed = False
        self._network_slugs = set()
        self.invoker = Invoker(self)
        self.invoker.invoke.connect(lambda fn: fn())
        outer = QVBoxLayout(self)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        layout = QVBoxLayout(body)
        scroll.setWidget(body)
        outer.addWidget(scroll)
        self.notice = QLabel('Тестовый интерфейс службы: управление VPN доступно только при поддержке службы.')
        self.notice.setWordWrap(True)
        layout.addWidget(self.notice)
        self.status = QLabel('Проверка службы…')
        layout.addWidget(self.status)
        server_row = QHBoxLayout()
        self.server_input = QLineEdit()
        self.server_input.setPlaceholderText('Адрес сервера HTTPS')
        self.server_button = QPushButton('Изменить сервер')
        self.server_button.clicked.connect(self.save_server)
        server_row.addWidget(self.server_input)
        server_row.addWidget(self.server_button)
        layout.addLayout(server_row)
        self.register_open_button = QPushButton('Добавить устройство в сеть…')
        self.register_open_button.setToolTip('Открыть окно регистрации устройства')
        self.register_open_button.clicked.connect(self.open_registration)
        layout.addWidget(self.register_open_button)
        self.auto_connect = QCheckBox('Автоматически подключать сети при запуске службы')
        self.auto_reconnect = QCheckBox('Переподключаться при обрыве')
        layout.addWidget(self.auto_connect)
        layout.addWidget(self.auto_reconnect)
        self.notifications = QCheckBox('Уведомлять о проблемах подключения')
        self.minimize_to_tray = QCheckBox('Сворачивать окно в трей')
        self.preferences_button = QPushButton('Сохранить настройки трея')
        self.preferences_button.clicked.connect(self.save_preferences)
        layout.addWidget(self.notifications)
        layout.addWidget(self.minimize_to_tray)
        layout.addWidget(self.preferences_button)
        layout.addWidget(QLabel('Автоподключение отдельных сетей (при следующем запуске службы):'))
        self.network_layout = QVBoxLayout()
        layout.addLayout(self.network_layout)
        self.save_button = QPushButton('Сохранить')
        self.refresh_button = QPushButton('Обновить')
        layout.addWidget(self.save_button)
        layout.addWidget(self.refresh_button)
        portable_row = QHBoxLayout()
        self.export_settings_button = QPushButton('Экспорт параметров')
        self.import_settings_button = QPushButton('Импорт параметров')
        self.export_settings_button.clicked.connect(self.export_settings)
        self.import_settings_button.clicked.connect(self.import_settings)
        portable_row.addWidget(self.export_settings_button)
        portable_row.addWidget(self.import_settings_button)
        layout.addLayout(portable_row)
        portable_note = QLabel('Переносятся только переключатели автоподключения и автоповтора, без профилей и ключей.')
        portable_note.setWordWrap(True)
        layout.addWidget(portable_note)
        self.diagnostic_button = QPushButton('Скопировать отчёт диагностики')
        self.diagnostic_button.clicked.connect(self.copy_diagnostics)
        layout.addWidget(self.diagnostic_button)
        layout.addWidget(QLabel('Проверка рабочего ресурса (TCP):'))
        resource_row = QHBoxLayout()
        self.resource_host = QLineEdit()
        self.resource_host.setPlaceholderText('Частный IPv4-адрес')
        self.resource_host.setMaxLength(15)
        self.resource_port = QLineEdit()
        self.resource_port.setPlaceholderText('TCP-порт')
        self.resource_port.setMaxLength(5)
        self.resource_button = QPushButton('Проверить')
        self.resource_button.clicked.connect(self.check_resource)
        resource_row.addWidget(self.resource_host)
        resource_row.addWidget(self.resource_port)
        resource_row.addWidget(self.resource_button)
        layout.addLayout(resource_row)
        self.resource_result = QLabel('Проверяется один TCP-порт; маршрут через VPN не подтверждается.')
        self.resource_result.setWordWrap(True)
        self.resource_result.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.resource_result)
        layout.addWidget(QLabel('История состояния (только пока открыто приложение):'))
        self.history_view = QPlainTextEdit()
        self.history_view.setReadOnly(True)
        self.history_view.setMaximumHeight(120)
        self.clear_history_button = QPushButton('Очистить историю')
        self.clear_history_button.clicked.connect(self.clear_history)
        layout.addWidget(self.history_view)
        layout.addWidget(self.clear_history_button)
        self._build_registration_dialog()
        self.save_button.clicked.connect(self.save)
        self.refresh_button.clicked.connect(self.refresh)
        self._build_tray()
        self._enable(False)
        self._tunnel_timer = QTimer(self)
        self._tunnel_timer.setInterval(2000)
        self._tunnel_timer.timeout.connect(self._poll_tunnel_status)
        self._tunnel_timer.start()
        QTimer.singleShot(0, self.refresh)

    def _build_registration_dialog(self):
        self.registration_dialog = QDialog(self)
        self.registration_dialog.setWindowTitle('Добавить устройство в сеть')
        self.registration_dialog.resize(480, 480)
        form = QVBoxLayout(self.registration_dialog)
        heading = QLabel('Добавить этот компьютер')
        heading.setStyleSheet('font-size: 16px; font-weight: 600;')
        form.addWidget(heading)
        self.enroll_server = QLabel('')
        self.enroll_server.setTextFormat(Qt.TextFormat.PlainText)
        self.enroll_server.setWordWrap(True)
        form.addWidget(self.enroll_server)

        self.discover_button = QPushButton('Обновить список сетей')
        self.discovery_result = QLabel('')
        self.discovery_result.setTextFormat(Qt.TextFormat.PlainText)
        self.discovery_result.setWordWrap(True)
        form.addWidget(self.discover_button)
        self.enroll_selection_hint = QLabel('Чтобы выбрать новую сеть, нажмите «Обновить список сетей».')
        self.enroll_selection_hint.setTextFormat(Qt.TextFormat.PlainText)
        self.enroll_selection_hint.setWordWrap(True)
        form.addWidget(self.enroll_selection_hint)
        form.addWidget(QLabel('Сеть'))
        self.enroll_network = QComboBox()
        self.enroll_network.setAccessibleName('Сеть для регистрации')
        form.addWidget(self.enroll_network)
        form.addWidget(QLabel('Протокол'))
        self.enroll_protocol = QComboBox()
        self.enroll_protocol.setAccessibleName('Протокол сети')
        form.addWidget(self.enroll_protocol)

        form.addWidget(QLabel('Способ доступа'))
        self.enroll_auth = QComboBox()
        self.enroll_auth.addItem('Пароль сети', 'password')
        self.enroll_auth.addItem('Код приглашения', 'token')
        self.enroll_auth.addItem('Без пароля и кода', 'none')
        form.addWidget(self.enroll_auth)
        self.enroll_password = QLineEdit()
        self.enroll_password.setPlaceholderText('Мастер-пароль сети, не пароль панели')
        self.enroll_password.setAccessibleName('Пароль сети')
        self.enroll_password.setMaxLength(128)
        self.enroll_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.enroll_token = QLineEdit()
        self.enroll_token.setPlaceholderText('Код приглашения в сеть')
        self.enroll_token.setAccessibleName('Код приглашения')
        self.enroll_token.setMaxLength(128)
        self.enroll_token.setEchoMode(QLineEdit.EchoMode.Password)
        form.addWidget(self.enroll_password)
        form.addWidget(self.enroll_token)
        self.enroll_email_option = QCheckBox('Указать электронную почту (необязательно)')
        self.enroll_email = QLineEdit()
        self.enroll_email.setPlaceholderText('Электронная почта')
        self.enroll_email.setMaxLength(254)
        form.addWidget(self.enroll_email_option)
        form.addWidget(self.enroll_email)

        self.enroll_notice = QLabel('')
        self.enroll_notice.setTextFormat(Qt.TextFormat.PlainText)
        self.enroll_notice.setWordWrap(True)
        form.addWidget(self.enroll_notice)
        self.enroll_reconcile = QPushButton('Подтвердить сохранённый профиль')
        form.addWidget(self.enroll_reconcile)
        actions = QHBoxLayout()
        self.enroll_button = QPushButton('Зарегистрировать')
        self.enroll_close_button = QPushButton('Закрыть')
        actions.addWidget(self.enroll_close_button)
        actions.addWidget(self.enroll_button)
        form.addLayout(actions)
        self.enroll_network.currentIndexChanged.connect(self._select_enrollment_network)
        self.enroll_auth.currentIndexChanged.connect(self._update_registration_auth)
        self.enroll_email_option.toggled.connect(self._update_registration_auth)
        self.enroll_button.clicked.connect(self.enroll)
        self.enroll_reconcile.clicked.connect(self.reconcile_enrollment)
        self.discover_button.clicked.connect(self.discover)
        self.enroll_close_button.clicked.connect(self.registration_dialog.reject)
        self.registration_dialog.finished.connect(self._clear_registration_secrets)
        self._update_registration_auth()

    def _clear_registration_secrets(self, *_args):
        self.enroll_token.clear()
        self.enroll_password.clear()
        self.enroll_email.clear()

    def _update_registration_auth(self, *_args):
        mode = self.enroll_auth.currentData()
        self.enroll_password.setVisible(mode == 'password')
        self.enroll_token.setVisible(mode == 'token')
        if mode != 'password':
            self.enroll_password.clear()
        if mode != 'token':
            self.enroll_token.clear()
        self.enroll_email.setVisible(self.enroll_email_option.isChecked())
        if not self.enroll_email_option.isChecked():
            self.enroll_email.clear()

    def open_registration(self):
        if self._closed or self._busy or self._baseline is None:
            return
        self._registration_succeeded = False
        if self._enrollment_clear:
            self.enroll_notice.clear()
        self.enroll_server.setText('Сервер: ' + (self._service_server or 'неизвестен'))
        self.registration_dialog.open()
        if self._enrollment_supported and self._enrollment_clear and not self._discovery_completed:
            self.discover()

    def _enable(self, enabled):
        self.register_open_button.setEnabled(enabled and self._baseline is not None)
        self.auto_connect.setEnabled(enabled)
        self.auto_reconnect.setEnabled(enabled)
        prefs_enabled = enabled and self._preferences is not None
        self.notifications.setEnabled(prefs_enabled)
        self.minimize_to_tray.setEnabled(prefs_enabled and self.tray is not None)
        self.preferences_button.setEnabled(prefs_enabled)
        self.save_button.setEnabled(enabled)
        self.export_settings_button.setEnabled(enabled and self._baseline is not None)
        self.import_settings_button.setEnabled(enabled and self._baseline is not None)
        self.refresh_button.setEnabled(enabled)
        self.discover_button.setEnabled(enabled)
        self.server_input.setEnabled(enabled and self._server_change_allowed)
        self.server_button.setEnabled(enabled and self._server_change_allowed)
        can_enroll = enabled and self._enrollment_supported and self._enrollment_clear
        self.enroll_network.setEnabled(can_enroll and self.enroll_network.count() > 0)
        self.enroll_protocol.setEnabled(can_enroll and self.enroll_protocol.count() > 0)
        self.enroll_auth.setEnabled(can_enroll)
        self.enroll_token.setEnabled(can_enroll)
        self.enroll_password.setEnabled(can_enroll)
        self.enroll_email_option.setEnabled(can_enroll)
        self.enroll_email.setEnabled(can_enroll)
        self.enroll_button.setEnabled(can_enroll and self.enroll_network.count() > 0 and self.enroll_protocol.count() > 0)
        self.enroll_reconcile.setVisible(self._enrollment_saved)
        self.enroll_reconcile.setEnabled(enabled and self._enrollment_saved)
        for checkbox, button in self._network_controls.values():
            checkbox.setEnabled(enabled)
            button.setEnabled(enabled)
        for combo, button in self._protocol_controls.values():
            combo.setEnabled(enabled)
            button.setEnabled(enabled)
        for _label, button in self._tunnel_controls.values():
            button.setEnabled(enabled and self._tunnel_supported)
        for button in self._remove_controls.values():
            button.setEnabled(enabled)
        for mode, host, button in self._office_controls.values():
            mode.setEnabled(enabled)
            host.setEnabled(enabled and mode.isChecked())
            button.setEnabled(enabled)

    def _build_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        from .window import make_icon
        self.tray = QSystemTrayIcon(make_icon('off'), self)
        menu = QMenu(self)
        menu.addAction('Открыть окно', self._show_from_tray)
        menu.addSeparator()
        menu.addAction('Выход из интерфейса', self._quit_from_tray)
        self.tray.setContextMenu(menu)
        self.tray.setToolTip('CSL-VPN — состояние службы неизвестно')
        self.tray.activated.connect(self._tray_activated)
        self.tray.show()

    def _tray_activated(self, reason):
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self._show_from_tray()

    def _show_from_tray(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _quit_from_tray(self):
        # This closes only the UI: it must not disconnect or stop the service.
        self._really_quit = True
        self.close()

    def _apply_snapshot_preferences(self, snapshot):
        try:
            prefs = validate_preferences(snapshot.get('preferences'))
        except (AttributeError, ValueError, TypeError):
            self._preferences = None
            return
        self._preferences = prefs
        self.notifications.setChecked(prefs['notifications'])
        self.minimize_to_tray.setChecked(prefs['minimize_to_tray'])

    def clear_history(self):
        self._history.clear()
        self.history_view.clear()

    def _update_tray(self, snapshot):
        category, icon, tooltip = tray_summary(snapshot)
        if self._history.observe(category):
            self.history_view.setPlainText('\n'.join(self._history.lines()))
        previous, self._tray_category = self._tray_category, category
        if self.tray is None:
            return
        from .window import make_icon
        self.tray.setIcon(make_icon(icon))
        self.tray.setToolTip(tooltip)
        now = time.monotonic()
        if (previous is not None and previous not in {'problem', 'unknown'}
                and category in {'problem', 'unknown'} and self._preferences is not None
                and self._preferences['notifications']
                and (self._last_notification is None or now - self._last_notification >= 60)):
            self._last_notification = now
            self.tray.showMessage('CSL-VPN', tooltip.removeprefix('CSL-VPN — '),
                                  QSystemTrayIcon.MessageIcon.Warning, 5000)

    def save_preferences(self):
        if self._closed or self._busy or self._preferences is None:
            return
        values = {'notifications': self.notifications.isChecked(),
                  'minimize_to_tray': (self.minimize_to_tray.isChecked() if self.tray is not None
                                       else self._preferences['minimize_to_tray'])}
        changes = {key: value for key, value in values.items() if value != self._preferences[key]}
        if not changes:
            return
        self._busy = True
        self._enable(False)
        self.status.setText('Сохранение настроек трея…')
        def done(prefs):
            if self._closed:
                return
            self._busy = False
            self._apply_snapshot_preferences({'preferences': prefs})
            self._enable(self._baseline is not None)
            self.status.setText('Настройки трея сохранены службой.')
        run_async(set_service_preferences, changes, invoker=self.invoker, on_done=done, on_error=self._failed)

    def export_settings(self):
        if self._closed or self._busy or self._baseline is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, 'Экспорт параметров', 'cslvpn-settings.json', 'JSON (*.json)')
        if not path:
            return
        try:
            # Export the currently displayed flags, which may not yet be saved.
            raw = encode_preferences({'auto_connect': self.auto_connect.isChecked(),
                                      'auto_reconnect': self.auto_reconnect.isChecked()})
            file = QSaveFile(path)
            if not file.open(QIODevice.OpenModeFlag.WriteOnly):
                raise OSError('file unavailable')
            if file.write(raw) != len(raw):
                file.cancelWriting()
                raise OSError('file write failed')
            if not file.commit():
                raise OSError('file commit failed')
        except Exception:
            self.status.setText('Не удалось экспортировать параметры.')
            return
        self.status.setText('Параметры экспортированы без профилей и ключей.')

    def import_settings(self):
        if self._closed or self._busy or self._baseline is None:
            return
        path, _ = QFileDialog.getOpenFileName(self, 'Импорт параметров', '', 'JSON (*.json)')
        if not path:
            return
        try:
            with open(path, 'rb') as source:
                values = decode_preferences(source.read(1025))
        except (OSError, ValueError):
            self.status.setText('Не удалось прочитать файл параметров.')
            return
        # Merely preview in controls. The existing Save action is the only write.
        self.auto_connect.setChecked(values['auto_connect'])
        self.auto_reconnect.setChecked(values['auto_reconnect'])
        self.status.setText('Параметры загружены для просмотра. Нажмите «Сохранить», чтобы применить.')

    def check_resource(self):
        if self._closed or self._checking_resource:
            return
        host, port = self.resource_host.text(), self.resource_port.text()
        self._checking_resource = True
        self.resource_button.setEnabled(False)
        self.resource_result.setText('Проверка TCP…')

        def done(outcome):
            self._checking_resource = False
            if self._closed:
                return
            messages = {
                'open': 'TCP-соединение установлено. Маршрут через VPN и работа приложения не проверены.',
                'timeout': 'Время ожидания TCP истекло. Причина и состояние VPN неизвестны.',
                'unreachable': 'TCP-соединение не установлено. Причина и состояние VPN неизвестны.',
            }
            self.resource_result.setText(messages.get(outcome, 'Результат проверки неизвестен.'))
            self.resource_button.setEnabled(True)

        def failed(_error):
            self._checking_resource = False
            if not self._closed:
                self.resource_result.setText('Укажите частный IPv4-адрес и TCP-порт от 1 до 65535.')
                self.resource_button.setEnabled(True)

        run_async(check_tcp_resource, host, port, invoker=self.invoker, on_done=done, on_error=failed)

    def copy_diagnostics(self):
        if self._closed or self._diagnosing:
            return
        self._diagnosing = True
        self.diagnostic_button.setEnabled(False)

        def query():
            try:
                snapshot = query_application_snapshot()
            except Exception:
                return diagnostic_report(None)
            try:
                settings = get_service_app_settings()
            except Exception:
                settings = None
            return diagnostic_report(snapshot, settings)

        def done(report):
            self._diagnosing = False
            if self._closed:
                return
            QApplication.clipboard().setText(report)
            self.diagnostic_button.setEnabled(True)
            self.status.setText('Отчёт скопирован. Handshake и трафик не проверялись.')

        def failed(_error):
            self._diagnosing = False
            if not self._closed:
                self.diagnostic_button.setEnabled(True)
                self.status.setText('Не удалось сформировать отчёт.')

        run_async(query, invoker=self.invoker, on_done=done, on_error=failed)

    def refresh(self):
        if self._closed or self._busy:
            return
        self._busy = True
        self._enable(False)
        self.status.setText('Проверка службы…')
        def query():
            capabilities = query_status().get('capabilities', [])
            supported = isinstance(capabilities, list) and all(name in capabilities for name in (
                'start_enrollment', 'enrollment_status', 'enrollment_recovery', 'acknowledge_saved_enrollment'))
            snapshot = query_application_snapshot()
            if not all(name in capabilities for name in ('get_app_settings', 'get_server')):
                return snapshot, None, None, False, None, False, False
            recovery = service_enrollment_recovery() if supported else None
            return (snapshot, get_service_app_settings(), get_service_server(), supported, recovery,
                    'remove_inactive_network' in capabilities, 'set_tunnel_desired' in capabilities)
        def done(result):
            if self._closed:
                return
            snapshot, settings, server, supported, recovery, self._remove_supported, self._tunnel_supported = result
            self._apply_snapshot_preferences(snapshot)
            self._update_tray(snapshot)
            self._enrollment_supported = supported
            self._enrollment_clear = bool(supported and recovery.get('state') == 'clear')
            self._enrollment_saved = bool(supported and recovery.get('state') == 'saved')
            if not supported:
                self.enroll_notice.setText('Регистрация через эту службу пока недоступна.')
            elif self._enrollment_saved:
                self.enroll_notice.setText('Профиль сохранён. Подтвердите его, чтобы завершить прерванную регистрацию.')
            elif not self._enrollment_clear:
                self.enroll_notice.setText('Результат предыдущей регистрации неизвестен. Не повторяйте запрос: требуется восстановление.')
            elif self._registration_succeeded:
                self.enroll_notice.setText('Устройство зарегистрировано. Закройте окно, чтобы увидеть сеть.')
            else:
                self.enroll_notice.setText('')
            networks = snapshot.get('networks', [])
            self._network_slugs = {item.get('slug') for item in networks if isinstance(item, dict) and type(item.get('slug')) is str}
            self._fill_enrollment_networks()
            total = snapshot.get('total_networks')
            self._server_change_allowed = ((not supported or self._enrollment_clear) and snapshot.get('truncated') is False
                                           and isinstance(networks, list)
                                           and type(total) is int and total == len(networks)
                                           and all(isinstance(item, dict) and item.get('enrolled') is False
                                                   for item in networks))
            if settings is None:
                self.server_input.clear()
                self._server_change_allowed = False
                self._baseline = None
                self._render_networks(snapshot)
                self.auto_connect.setChecked(snapshot.get('auto_connect') is True)
                self.auto_reconnect.setChecked(False)
                self.status.setText(f"Служба доступна: только просмотр. Сетей: {snapshot.get('total_networks', 0)}")
                self._busy = False
                self._enable(False)
                self.refresh_button.setEnabled(True)
                return
            if self._service_server != server:
                self._discovered.clear()
                self._discovery_completed = False
                self._fill_enrollment_networks()
            self._service_server = server
            self.enroll_server.setText('Сервер: ' + server)
            self.server_input.setText(server)
            self._baseline = dict(settings)
            self._render_networks(snapshot)
            self.auto_connect.setChecked(settings['auto_connect'])
            self.auto_reconnect.setChecked(settings['auto_reconnect'])
            count = snapshot.get('total_networks')
            if type(count) is not int or count < 0:
                count = 0
            suffix = ' (показана только часть)' if snapshot.get('truncated') is True else ''
            self.status.setText(f'Служба доступна. Сетей: {count}{suffix}')
            self._busy = False
            self._enable(True)
        run_async(query, invoker=self.invoker, on_done=done, on_error=self._failed)

    def save(self):
        if self._closed or self._busy or self._baseline is None:
            return
        values = {'auto_connect': self.auto_connect.isChecked(),
                  'auto_reconnect': self.auto_reconnect.isChecked()}
        changes = {key: value for key, value in values.items() if value != self._baseline[key]}
        if not changes:
            return
        self._busy = True
        self._enable(False)
        self.status.setText('Сохранение…')
        def done(settings):
            if self._closed:
                return
            self._baseline = dict(settings)
            self.auto_connect.setChecked(settings['auto_connect'])
            self.auto_reconnect.setChecked(settings['auto_reconnect'])
            self.status.setText('Настройки сохранены службой.')
            self._busy = False
            self._enable(True)
        run_async(set_service_app_settings, changes, invoker=self.invoker,
                  on_done=done, on_error=self._failed)

    def save_server(self):
        if self._closed or self._busy or not self._server_change_allowed:
            return
        self._busy = True
        self._enable(False)
        self.status.setText('Сохранение адреса сервера…')
        def done(server):
            if self._closed:
                return
            self._service_server = server
            self.enroll_server.setText('Сервер: ' + server)
            self.server_input.setText(server)
            self.discovery_result.clear()
            self._discovered.clear()
            self._discovery_completed = False
            self._fill_enrollment_networks()
            self.status.setText('Адрес сервера сохранён службой.')
            self._busy = False
            self._enable(True)
        def failed(_error):
            if not self._closed:
                self.status.setText('Не удалось изменить сервер. Проверьте адрес и регистрацию сетей.')
                self._busy = False
                self._enable(True)
        run_async(set_service_server, self.server_input.text().strip(), invoker=self.invoker,
                  on_done=done, on_error=failed)

    def discover(self):
        if self._closed or self._busy:
            return
        self._busy = True
        self._discovered.clear()
        self._discovery_completed = False
        self._fill_enrollment_networks()
        self._enable(False)
        self.status.setText('Загрузка сетей…')
        self.enroll_selection_hint.setText('Ищем сети на сервере…')
        def query():
            job_id = start_service_discovery()
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                job = service_discovery_status(job_id)
                if job['state'] == 'complete':
                    return job.get('result')
                if job['state'] == 'error':
                    raise RuntimeError('discovery failed')
                time.sleep(0.2)
            raise TimeoutError('discovery timed out')
        def done(result):
            if self._closed:
                return
            if not isinstance(result, dict) or not isinstance(result.get('networks'), list):
                failed(None)
                return
            lines = []
            for network in result['networks'][:8]:
                if isinstance(network, dict):
                    lines.append(f"{network.get('name', '')} · {network.get('cidr', '')}")
            if result.get('truncated') is True:
                lines.append('Показана только часть сетей.')
            self.discovery_result.setText('\n'.join(lines) if lines else 'Нет доступных сетей.')
            from ..service_runtime import valid_network_id
            self._discovered = {}
            for network in result['networks'][:8]:
                if (type(network) is dict and valid_network_id(network.get('slug'))
                        and type(network.get('name')) is str and type(network.get('protocols')) is list):
                    self._discovered.setdefault(network['slug'], network)
            self._discovery_completed = True
            self._fill_enrollment_networks()
            self.status.setText('Список сетей загружен службой.')
            self._busy = False
            self._enable(True)
        def failed(_error):
            if not self._closed:
                self._busy = False
                self.status.setText('Не удалось загрузить список сетей. Проверьте сервер.')
                self.enroll_selection_hint.setText('Не удалось загрузить сети. Проверьте сервер и нажмите «Обновить список сетей».')
                self._enable(True)
        run_async(query, invoker=self.invoker, on_done=done, on_error=failed)

    def _fill_enrollment_networks(self):
        self.enroll_network.blockSignals(True)
        self.enroll_network.clear()
        for slug, network in self._discovered.items():
            if slug not in self._network_slugs:
                self.enroll_network.addItem(network['name'], slug)
        self.enroll_network.blockSignals(False)
        self._select_enrollment_network()

    def _select_enrollment_network(self, *_args):
        slug = self.enroll_network.currentData()
        item = self._discovered.get(slug, {})
        offered = item.get('protocols', [])
        self.enroll_protocol.clear()
        for key, label in PROTOCOLS:
            if key in offered:
                self.enroll_protocol.addItem(label, key)
        if not self._discovery_completed:
            hint = 'Чтобы выбрать новую сеть, нажмите «Обновить список сетей».'
        elif not self._discovered:
            hint = 'Не найдено сетей, подходящих для регистрации.'
        elif self.enroll_network.count() == 0:
            hint = 'Показанные подходящие сети уже есть на устройстве. Повторная регистрация заблокирована.'
        elif self.enroll_protocol.count() == 0:
            hint = 'Для выбранной сети нет протоколов, поддерживаемых этой службой.'
        else:
            hint = ''
        self.enroll_selection_hint.setText(hint)
        self._enable(not self._busy and not self._closed and self._baseline is not None)

    def enroll(self):
        if self._closed or self._busy or not self._enrollment_supported or not self._enrollment_clear:
            return
        slug, protocol = self.enroll_network.currentData(), self.enroll_protocol.currentData()
        if slug not in self._discovered or not protocol:
            return
        mode = self.enroll_auth.currentData()
        if mode not in ('password', 'token', 'none'):
            self.enroll_notice.setText('Выберите способ доступа.')
            return
        token = self.enroll_token.text().strip() if mode == 'token' else ''
        password = self.enroll_password.text() if mode == 'password' else ''
        email = self.enroll_email.text().strip() if self.enroll_email_option.isChecked() else ''
        if mode == 'password' and not password:
            self.enroll_notice.setText('Введите пароль сети или выберите другой способ доступа.')
            return
        if mode == 'token' and not token:
            self.enroll_notice.setText('Введите код приглашения или выберите другой способ доступа.')
            return
        self.enroll_token.clear()
        self.enroll_password.clear()
        self._registration_succeeded = False
        self._busy = True
        self._enrollment_clear = False
        self._enable(False)
        self.enroll_notice.setText('Регистрируем устройство. Подождите, не отправляйте запрос повторно.')
        self.status.setText('Регистрация устройства службой…')
        def query():
            job_id = start_service_enrollment(slug, protocol, token, email, password)
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline:
                job = service_enrollment_status(job_id)
                if job['state'] == 'complete':
                    return job['result']['outcome']
                if job['state'] == 'error':
                    break
                time.sleep(.2)
            return 'recovery_required'
        def done(outcome):
            if self._closed:
                return
            self._busy = False
            if outcome == 'complete':
                self._registration_succeeded = True
                self.enroll_notice.setText('Устройство зарегистрировано. Закройте окно, чтобы увидеть сеть.')
                self.refresh()
            else:
                self.status.setText('Результат регистрации неизвестен. Не повторяйте запрос; обновите состояние.')
                self.enroll_notice.setText('Возможно, устройство уже создано на сервере. Требуется восстановление.')
                self._enable(True)
        def failed(_error):
            if self._closed:
                return
            self._busy = False
            self.status.setText('Результат регистрации неизвестен. Не повторяйте запрос; обновите состояние.')
            self.enroll_notice.setText('Возможно, устройство уже создано на сервере. Требуется восстановление.')
            self._enable(True)
        run_async(query, invoker=self.invoker, on_done=done, on_error=failed)

    def reconcile_enrollment(self):
        if self._closed or self._busy or not self._enrollment_saved:
            return
        self._busy = True
        self._enable(False)
        self.status.setText('Проверка сохранённого профиля…')
        def done(_result):
            if not self._closed:
                self._busy = False
                self.refresh()
        run_async(acknowledge_service_saved_enrollment, invoker=self.invoker, on_done=done, on_error=self._failed)

    def _render_networks(self, snapshot):
        from ..service_runtime import PROTOCOL_BITS, valid_network_id
        while self.network_layout.count():
            item = self.network_layout.takeAt(0)
            widget = item.widget()
            if widget:
                widget.deleteLater()
        self._network_controls.clear()
        self._protocol_controls.clear()
        self._office_controls.clear()
        self._office_baselines.clear()
        self._remove_controls.clear()
        self._tunnel_controls.clear()
        networks = snapshot.get('networks', [])
        if not isinstance(networks, list):
            return
        for network in networks:
            if not isinstance(network, dict):
                continue
            slug = network.get('slug')
            if network.get('auto_connect_editable') is not True or not valid_network_id(slug):
                continue
            if type(network.get('auto_connect')) is not bool:
                continue
            row = QWidget()
            row_layout = QVBoxLayout(row)
            auto_row = QHBoxLayout()
            checkbox = QCheckBox(str(network.get('name') or slug))
            checkbox.setChecked(network['auto_connect'])
            button = QPushButton('Применить')
            button.clicked.connect(lambda _checked=False, key=slug: self.save_network(key))
            auto_row.addWidget(checkbox)
            auto_row.addWidget(button)
            row_layout.addLayout(auto_row)
            self.network_layout.addWidget(row)
            self._network_controls[slug] = (checkbox, button)
            if network.get('enrolled') is True:
                info = QLabel(f"Адрес: {network.get('vpn_ip') or '—'} · Подсеть: {network.get('network_cidr') or '—'}")
                info.setTextFormat(Qt.TextFormat.PlainText)
                row_layout.addWidget(info)
            tunnel = network.get('tunnel')
            if self._valid_tunnel(tunnel):
                tunnel_row = QHBoxLayout()
                tunnel_label = QLabel()
                tunnel_label.setTextFormat(Qt.TextFormat.PlainText)
                tunnel_button = QPushButton()
                tunnel_button.clicked.connect(lambda _checked=False, key=slug: self.toggle_tunnel(key))
                tunnel_row.addWidget(tunnel_label, 1)
                tunnel_row.addWidget(tunnel_button)
                row_layout.addLayout(tunnel_row)
                self._tunnel_controls[slug] = (tunnel_label, tunnel_button)
                self._set_tunnel_status(slug, tunnel)
            mask = network.get('protocol_mask')
            supported = [key for key, _label in PROTOCOLS
                         if type(mask) is int and mask >= 0 and mask & PROTOCOL_BITS.get(key, 0)]
            current = network.get('protocol')
            if network.get('enrolled') is True and supported:
                protocol_row = QHBoxLayout()
                combo = QComboBox()
                for key, label in PROTOCOLS:
                    if key in supported:
                        combo.addItem(label, key)
                selected = combo.findData(current)
                if selected >= 0:
                    combo.setCurrentIndex(selected)
                apply_protocol = QPushButton('Применить протокол')
                apply_protocol.clicked.connect(lambda _checked=False, key=slug: self.save_protocol(key))
                protocol_row.addWidget(combo, 1)
                protocol_row.addWidget(apply_protocol)
                row_layout.addLayout(protocol_row)
                self._protocol_controls[slug] = (combo, apply_protocol)
            if type(network.get('office_mode')) is bool and type(network.get('office_host')) is str:
                office_row = QHBoxLayout()
                mode = QCheckBox('В офисе (WireGuard)')
                mode.setChecked(network['office_mode'])
                host = QLineEdit(network['office_host'])
                host.setPlaceholderText('10.254.100.252')
                host.setEnabled(mode.isChecked())
                mode.toggled.connect(lambda on, field=host: field.setEnabled(on and not self._busy))
                apply_office = QPushButton('Применить')
                apply_office.clicked.connect(lambda _checked=False, key=slug: self.save_office(key))
                office_row.addWidget(mode)
                office_row.addWidget(host)
                office_row.addWidget(apply_office)
                row_layout.addLayout(office_row)
                self._office_controls[slug] = (mode, host, apply_office)
                self._office_baselines[slug] = {'office_mode': network['office_mode'],
                                                'office_host': network['office_host']}
            if self._remove_supported:
                remove = QPushButton('Удалить сеть с устройства')
                remove.clicked.connect(lambda _checked=False, key=slug: self.remove_network(key))
                row_layout.addWidget(remove)
                self._remove_controls[slug] = remove

    @staticmethod
    def _valid_tunnel(tunnel):
        return (type(tunnel) is dict and set(tunnel) == {'state', 'desired'}
                and type(tunnel['state']) is str and tunnel['state'] in {'idle', 'connecting', 'connected', 'disconnecting',
                                        'cleanup', 'retrying', 'blocked', 'error'}
                and type(tunnel['desired']) is bool)

    def _set_tunnel_status(self, slug, tunnel):
        if slug not in self._tunnel_controls or not self._valid_tunnel(tunnel):
            return
        names = {'idle': 'Не подключено', 'connecting': 'Подключение…',
                 'connected': 'Туннель запущен (handshake не проверен)',
                 'disconnecting': 'Отключение…', 'cleanup': 'Очистка туннеля…',
                 'retrying': 'Ожидание повтора', 'blocked': 'Доступ запрещён сервером',
                 'error': 'Ошибка туннеля'}
        label, button = self._tunnel_controls[slug]
        label.setText(names[tunnel['state']])
        button.setProperty('desired', tunnel['desired'])
        button.setText('Отключить' if tunnel['desired'] else 'Подключить')
        button.setEnabled(self._tunnel_supported and not self._busy and self._baseline is not None)

    def toggle_tunnel(self, slug):
        if self._closed or self._busy or not self._tunnel_supported or slug not in self._tunnel_controls:
            return
        _label, button = self._tunnel_controls[slug]
        desired = not bool(button.property('desired'))
        self._busy = True
        self._enable(False)
        self.status.setText('Отправка команды службе…')
        def done(tunnel):
            if self._closed:
                return
            self._busy = False
            self._set_tunnel_status(slug, tunnel)
            self.status.setText('Команда принята службой; handshake не проверен.')
            self._enable(True)
        run_async(set_service_tunnel_desired, slug, desired, invoker=self.invoker,
                  on_done=done, on_error=self._failed)

    def _poll_tunnel_status(self):
        if self._closed or self._busy or self._polling_tunnels or (not self._tunnel_controls and self.tray is None):
            return
        self._polling_tunnels = True
        def done(snapshot):
            self._polling_tunnels = False
            if self._closed:
                return
            self._update_tray(snapshot)
            networks = snapshot.get('networks', []) if type(snapshot) is dict else []
            if type(networks) is not list:
                return
            for network in networks:
                if type(network) is dict and type(network.get('slug')) is str:
                    self._set_tunnel_status(network['slug'], network.get('tunnel'))
        def failed(_error):
            self._polling_tunnels = False
            if not self._closed:
                self._update_tray(None)
                for label, button in self._tunnel_controls.values():
                    label.setText('Состояние службы недоступно')
                    button.setEnabled(False)
        run_async(query_application_snapshot, invoker=self.invoker, on_done=done, on_error=failed)

    def remove_network(self, slug):
        if self._closed or self._busy or slug not in self._remove_controls:
            return
        answer = QMessageBox.question(
            self, 'CSL-VPN',
            'Удалить сохранённый профиль и ключи этой сети с устройства? '
            'На сервере устройство останется зарегистрированным. '
            'Повторное получение ключей не гарантировано.',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._busy = True
        self._enable(False)
        self.status.setText('Удаление профиля…')
        def done(_result):
            if not self._closed:
                self._busy = False
                self.refresh()
        run_async(remove_service_inactive_network, slug, invoker=self.invoker,
                  on_done=done, on_error=self._failed)

    def save_network(self, slug):
        if self._closed or self._busy or slug not in self._network_controls:
            return
        checkbox, _button = self._network_controls[slug]
        self._busy = True
        self._enable(False)
        self.status.setText('Сохранение сети…')
        def done(value):
            if self._closed:
                return
            checkbox.setChecked(value)
            self.status.setText('Настройка сети сохранена службой.')
            self._busy = False
            self._enable(True)
        run_async(set_service_network_auto_connect, slug, checkbox.isChecked(), invoker=self.invoker,
                  on_done=done, on_error=self._failed)

    def save_protocol(self, slug):
        if self._closed or self._busy or slug not in self._protocol_controls:
            return
        combo, _button = self._protocol_controls[slug]
        protocol = combo.currentData()
        self._busy = True
        self._enable(False)
        self.status.setText('Сохранение протокола…')
        def done(value):
            if self._closed:
                return
            combo.setCurrentIndex(combo.findData(value))
            self.status.setText('Протокол сохранён службой; VPN пока не управляется службой.')
            self._busy = False
            self._enable(True)
        def failed(_error):
            if not self._closed:
                self.status.setText('Не удалось сохранить протокол. Обновите состояние сети.')
                self._busy = False
                self._enable(True)
        run_async(set_service_network_protocol, slug, protocol, invoker=self.invoker,
                  on_done=done, on_error=failed)

    def save_office(self, slug):
        if self._closed or self._busy or slug not in self._office_controls:
            return
        mode, host, _button = self._office_controls[slug]
        baseline = self._office_baselines[slug]
        values = {'office_mode': mode.isChecked()}
        if mode.isChecked():
            values['office_host'] = host.text().strip()
        changes = {key: value for key, value in values.items() if value != baseline[key]}
        if not changes:
            return
        self._busy = True
        self._enable(False)
        self.status.setText('Сохранение режима офиса…')
        def done(office):
            if self._closed:
                return
            self._office_baselines[slug] = dict(office)
            mode.setChecked(office['office_mode'])
            host.setText(office['office_host'])
            self.status.setText('Режим офиса сохранён. Подключите сеть, чтобы применить настройку.')
            self._busy = False
            self._enable(True)
        def failed(_error):
            if not self._closed:
                self.status.setText('Не удалось сохранить режим офиса. Проверьте частный IPv4-адрес.')
                self._busy = False
                self._enable(True)
        run_async(set_service_network_office, slug, changes, invoker=self.invoker,
                  on_done=done, on_error=failed)

    def _failed(self, _error):
        if not self._closed:
            self._busy = False
            self._baseline = None
            self._update_tray(None)
            self.status.setText('Служба недоступна или отказала в доступе.')
            self._enable(False)
            self.refresh_button.setEnabled(True)

    def closeEvent(self, event):  # noqa: N802
        if (not self._really_quit and self.tray is not None and self._preferences is not None
                and self._preferences['minimize_to_tray']):
            event.ignore()
            self.hide()
            return
        self._closed = True
        self._tunnel_timer.stop()
        if self.tray is not None:
            self.tray.hide()
        event.accept()
