"""Limited test-only GUI that never constructs a local ClientCore.

Not a replacement for the normal application: no connection or enrollment UI.
It fails closed when the experimental service is unavailable.
"""
from __future__ import annotations

import time

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QHBoxLayout, QLabel, QLineEdit,
                               QPushButton, QVBoxLayout, QWidget)

from ..service_pipe import (get_service_app_settings, query_application_snapshot,
                            set_service_app_settings, set_service_network_auto_connect,
                            start_service_discovery, service_discovery_status,
                            get_service_server, set_service_server, set_service_network_office,
                            set_service_network_protocol)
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
        self._busy = False
        self._server_change_allowed = False
        self.invoker = Invoker(self)
        self.invoker.invoke.connect(lambda fn: fn())
        layout = QVBoxLayout(self)
        notice = QLabel('Тестовый интерфейс: только настройки приложения. VPN пока не управляется службой.')
        notice.setWordWrap(True)
        layout.addWidget(notice)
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
        self.auto_connect = QCheckBox('Автоматически подключать сети')
        self.auto_reconnect = QCheckBox('Переподключаться при обрыве')
        layout.addWidget(self.auto_connect)
        layout.addWidget(self.auto_reconnect)
        layout.addWidget(QLabel('Автоподключение отдельных сетей:'))
        self.network_layout = QVBoxLayout()
        layout.addLayout(self.network_layout)
        self.save_button = QPushButton('Сохранить')
        self.refresh_button = QPushButton('Обновить')
        layout.addWidget(self.save_button)
        layout.addWidget(self.refresh_button)
        self.discover_button = QPushButton('Найти сети на сервере')
        self.discovery_result = QLabel('')
        self.discovery_result.setTextFormat(Qt.TextFormat.PlainText)
        self.discovery_result.setWordWrap(True)
        layout.addWidget(self.discover_button)
        layout.addWidget(self.discovery_result)
        self.discover_button.clicked.connect(self.discover)
        self.save_button.clicked.connect(self.save)
        self.refresh_button.clicked.connect(self.refresh)
        self._enable(False)
        QTimer.singleShot(0, self.refresh)

    def _enable(self, enabled):
        self.auto_connect.setEnabled(enabled)
        self.auto_reconnect.setEnabled(enabled)
        self.save_button.setEnabled(enabled)
        self.refresh_button.setEnabled(enabled)
        self.discover_button.setEnabled(enabled)
        self.server_input.setEnabled(enabled and self._server_change_allowed)
        self.server_button.setEnabled(enabled and self._server_change_allowed)
        for checkbox, button in self._network_controls.values():
            checkbox.setEnabled(enabled)
            button.setEnabled(enabled)
        for combo, button in self._protocol_controls.values():
            combo.setEnabled(enabled)
            button.setEnabled(enabled)
        for mode, host, button in self._office_controls.values():
            mode.setEnabled(enabled)
            host.setEnabled(enabled and mode.isChecked())
            button.setEnabled(enabled)

    def refresh(self):
        if self._closed or self._busy:
            return
        self._busy = True
        self._enable(False)
        self.status.setText('Проверка службы…')
        def query():
            return query_application_snapshot(), get_service_app_settings(), get_service_server()
        def done(result):
            if self._closed:
                return
            snapshot, settings, server = result
            networks = snapshot.get('networks', [])
            total = snapshot.get('total_networks')
            self._server_change_allowed = (snapshot.get('truncated') is False
                                           and isinstance(networks, list)
                                           and type(total) is int and total == len(networks)
                                           and all(isinstance(item, dict) and item.get('enrolled') is False
                                                   for item in networks))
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
            self.server_input.setText(server)
            self.discovery_result.clear()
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
        self._enable(False)
        self.status.setText('Загрузка сетей…')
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
                self._failed(None)
                return
            lines = []
            for network in result['networks'][:8]:
                if isinstance(network, dict):
                    lines.append(f"{network.get('name', '')} · {network.get('cidr', '')}")
            if result.get('truncated') is True:
                lines.append('Показана только часть сетей.')
            self.discovery_result.setText('\n'.join(lines) if lines else 'Нет доступных сетей.')
            self.status.setText('Список сетей загружен службой.')
            self._busy = False
            self._enable(True)
        def failed(_error):
            if not self._closed:
                self._busy = False
                self.status.setText('Не удалось загрузить список сетей. Проверьте сервер.')
                self._enable(True)
        run_async(query, invoker=self.invoker, on_done=done, on_error=failed)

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
            self.status.setText('Режим офиса сохранён службой; VPN пока не управляется службой.')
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
            self.status.setText('Служба недоступна или отказала в доступе.')
            self._enable(False)
            self.refresh_button.setEnabled(True)

    def closeEvent(self, event):  # noqa: N802
        self._closed = True
        event.accept()
