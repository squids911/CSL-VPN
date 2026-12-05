"""Limited test-only GUI that never constructs a local ClientCore.

Not a replacement for the normal application: no connection or enrollment UI.
It fails closed when the experimental service is unavailable.
"""
from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QCheckBox, QLabel, QPushButton, QVBoxLayout, QWidget

from ..service_pipe import (get_service_app_settings, query_application_snapshot,
                            set_service_app_settings)
from .dialogs import Invoker, run_async


class ServiceWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('CSL-VPN — экспериментальная служба')
        self.resize(460, 240)
        self._closed = False
        self._baseline = None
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

    def refresh(self):
        if self._closed:
            return
        self._enable(False)
        self.status.setText('Проверка службы…')
        def query():
            return query_application_snapshot(), get_service_app_settings()
        def done(result):
            if self._closed:
                return
            snapshot, settings = result
            self._baseline = dict(settings)
            self.auto_connect.setChecked(settings['auto_connect'])
            self.auto_reconnect.setChecked(settings['auto_reconnect'])
            count = snapshot.get('total_networks')
            if type(count) is not int or count < 0:
                count = 0
            self.status.setText(f'Служба доступна. Сетей: {count}')
            self._enable(True)
        run_async(query, invoker=self.invoker, on_done=done, on_error=self._failed)

    def save(self):
        if self._closed or self._baseline is None:
            return
        values = {'auto_connect': self.auto_connect.isChecked(),
                  'auto_reconnect': self.auto_reconnect.isChecked()}
        changes = {key: value for key, value in values.items() if value != self._baseline[key]}
        if not changes:
            return
        self._enable(False)
        self.status.setText('Сохранение…')
        def done(settings):
            if self._closed:
                return
            self._baseline = dict(settings)
            self.auto_connect.setChecked(settings['auto_connect'])
            self.auto_reconnect.setChecked(settings['auto_reconnect'])
            self.status.setText('Настройки сохранены службой.')
            self._enable(True)
        run_async(set_service_app_settings, changes, invoker=self.invoker,
                  on_done=done, on_error=self._failed)

    def _failed(self, _error):
        if not self._closed:
            self._baseline = None
            self.status.setText('Служба недоступна или отказала в доступе.')
            self._enable(False)
            self.refresh_button.setEnabled(True)

    def closeEvent(self, event):  # noqa: N802
        self._closed = True
        event.accept()
