"""Bounded, in-memory, non-secret aggregate status history for the GUI.

Only fixed categories are recorded. Does not log identifiers, exceptions,
addresses, credentials or traffic. History disappears when the UI exits.
"""
from collections import deque
from datetime import datetime

_LABELS = {
    'unknown': 'Состояние службы или сетей неизвестно',
    'idle': 'Нет запущенных туннелей',
    'working': 'Подключение или отключение',
    'started': 'Туннель запущен; handshake не проверен',
    'problem': 'Ошибка, очистка или ожидание повтора',
}


class SessionHistory:
    def __init__(self, *, clock=datetime.now, limit=100):
        if not callable(clock) or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('invalid history configuration')
        self._clock = clock
        self._items = deque(maxlen=limit)
        self._last = None

    def observe(self, category):
        if type(category) is not str or category not in _LABELS:
            category = 'unknown'
        if category == self._last:
            return False
        value = self._clock()
        if not isinstance(value, datetime):
            raise ValueError('invalid history time')
        self._items.append(value.strftime('%H:%M:%S') + ' — ' + _LABELS[category])
        self._last = category
        return True

    def lines(self):
        return tuple(self._items)

    def clear(self):
        self._items.clear()
        self._last = None
