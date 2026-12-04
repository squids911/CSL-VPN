"""Журнал клиента: кольцевой буфер в памяти и файл при включённом debug mode.

В журнал попадает всё, что помогает разобраться с подключением: шаги туннеля,
ответы API, ошибки. Секреты (токены, пароли, ключи) вырезаются до записи.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path

# Пять уровней детализации (по возрастанию важности). TRACE — самый подробный:
# команды туннелей, ответы API, ход теста скорости.
LEVELS = {"TRACE": 5, "DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40}
LEVEL_NAMES = tuple(LEVELS)
MAX_FILE_BYTES = 2 * 1024 * 1024


@dataclass
class LogRecord:
    ts: float
    level: str
    source: str
    message: str

    def formatted(self) -> str:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.ts))
        return f"{stamp}.{int(self.ts % 1 * 1000):03d}  {self.level:<5} {self.source:<10} {self.message}"


class ClientLog:
    def __init__(self, maxlen: int = 5000):
        self._buffer: deque[LogRecord] = deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self._subscribers: list = []
        self._secrets: set[str] = set()
        self._file = None
        self._file_path: Path | None = None
        self.debug = False
        self.min_level = "DEBUG"  # в файл и на сервер пишем не ниже этого уровня

    # ------------------------------------------------------------------ #
    def add_secret(self, value: str) -> None:
        """Значение, которое не должно попадать в журнал (токен, пароль, ключ)."""
        if value and len(value) >= 6:
            self._secrets.add(value)

    def redact(self, text: str) -> str:
        for secret in self._secrets:
            if secret in text:
                text = text.replace(secret, "***")
        return text

    def subscribe(self, callback) -> None:
        with self._lock:
            self._subscribers.append(callback)

    def unsubscribe(self, callback) -> None:
        with self._lock:
            if callback in self._subscribers:
                self._subscribers.remove(callback)

    # ------------------------------------------------------------------ #
    def set_level(self, level: str) -> None:
        """Минимальный уровень для записи в файл и отправки на сервер."""
        level = (level or "").upper()
        if level in LEVELS:
            self.min_level = level

    def level_ok(self, level: str) -> bool:
        return LEVELS.get(level, 20) >= LEVELS.get(self.min_level, 10)

    def log(self, level: str, source: str, message: str) -> LogRecord:
        record = LogRecord(time.time(), level.upper(), source, self.redact(str(message)))
        with self._lock:
            self._buffer.append(record)
            if self.debug and self._file is not None and self.level_ok(record.level):
                try:
                    self._file.write(record.formatted() + "\n")
                    self._file.flush()
                except OSError:
                    pass
            subscribers = list(self._subscribers)
        for callback in subscribers:
            try:
                callback(record)
            except Exception:  # noqa: BLE001 — подписчик не должен ронять журнал
                pass
        return record

    def trace(self, source: str, message: str) -> LogRecord:
        return self.log("TRACE", source, message)

    def debug_(self, source: str, message: str) -> LogRecord:
        return self.log("DEBUG", source, message)

    def info(self, source: str, message: str) -> LogRecord:
        return self.log("INFO", source, message)

    def warn(self, source: str, message: str) -> LogRecord:
        return self.log("WARN", source, message)

    def error(self, source: str, message: str) -> LogRecord:
        return self.log("ERROR", source, message)

    # ------------------------------------------------------------------ #
    def records(self) -> list[LogRecord]:
        with self._lock:
            return list(self._buffer)

    def clear(self) -> None:
        with self._lock:
            self._buffer.clear()

    # ------------------------------------------------------------------ #
    def set_debug(self, enabled: bool, log_dir: Path | None = None) -> None:
        """Включить/выключить подробный журнал и запись в файл."""
        with self._lock:
            self.debug = bool(enabled)
            if self._file is not None:
                try:
                    self._file.close()
                except OSError:
                    pass
                self._file = None
            self._file_path = None
            if self.debug and log_dir is not None:
                try:
                    log_dir.mkdir(parents=True, exist_ok=True)
                    path = log_dir / "client.log"
                    if path.exists() and path.stat().st_size > MAX_FILE_BYTES:
                        path.replace(log_dir / "client.log.1")
                    self._file = path.open("a", encoding="utf-8")
                    self._file_path = path
                except OSError:
                    self._file = None

    @property
    def file_path(self) -> Path | None:
        return self._file_path

    def export(self, path: Path) -> Path:
        path = Path(path)
        path.write_text(self.as_text(), encoding="utf-8")
        return path

    def as_text(self, respect_level: bool = True) -> str:
        """Весь буфер текстом (для экспорта и отправки на сервер)."""
        with self._lock:
            records = list(self._buffer)
        lines = [r.formatted() for r in records
                 if not respect_level or self.level_ok(r.level)]
        return "\n".join(lines) + ("\n" if lines else "")
