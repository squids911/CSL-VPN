"""Limited test-only GUI that never constructs a local ClientCore.

Not a replacement for the normal application: no connection or enrollment UI.
It fails closed when the experimental service is unavailable.
"""
from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from ..service_pipe import (get_service_app_settings, query_application_snapshot,
                            set_service_app_settings, set_service_network_auto_connect)
from .dialogs import Invoker, run_async


class ServiceWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('CSL-VPN — экспериментальная служба')
        self.resize(460, 240)
        self._closed = False
        self._baseline = None
        self._network_controls = {}
        self._busy = False
        self.invoker = Invoker(self)
        self.invoker.invoke.connect(lambda fn: fn())
        layout = QVBoxLayout(self)
        notice = QLabel('Тестовый интерфейс: только настройки приложения. VPN пока не управляется службой.')
        notice.setWordWrap(True)
        layout.addWidget(notice)
        self.status = QLabel('Проверка службы…')
        layout.addWidget(self.status)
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
        self.save_button.clicked.connect(self.save)
        self.refresh_button.clicked.connect(self.refresh)
        self._enable(False)
        QTimer.singleShot(0, self.refresh)

    def _enable(self, enabled):
        self.auto_connect.setEnabled(enabled)
        self.auto_reconnect.setEnabled(enabled)
        self.save_button.setEnabled(enabled)
        self.refresh_button.setEnabled(enabled)
        for checkbox, button in self._network_controls.values():
            checkbox.setEnabled(enabled)
            button.setEnabled(enabled)

    def refresh(self):
        if self._closed or self._busy:
            return
        self._busy = True
        self._enable(False)
        self.status.setText('Проверка службы…')
        def query():
            return query_application_snapshot(), get_service_app_settings()
        def done(result):
            if self._closed:
                return
            snapshot, settings = result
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

    def _render_networks(self, snapshot):
        from ..service_runtime import valid_network_id
        while self.network_layout.count():
            item = self.network_layout.takeAt(0)
            widget = item.widget()
            if widget:
                widget.deleteLater()
        self._network_controls.clear()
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
            row_layout = QHBoxLayout(row)
            checkbox = QCheckBox(str(network.get('name') or slug))
            checkbox.setChecked(network['auto_connect'])
            button = QPushButton('Применить')
            button.clicked.connect(lambda _checked=False, key=slug: self.save_network(key))
            row_layout.addWidget(checkbox)
            row_layout.addWidget(button)
            self.network_layout.addWidget(row)
            self._network_controls[slug] = (checkbox, button)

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
