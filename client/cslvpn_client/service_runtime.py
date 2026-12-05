"""Isolated application-core integration for service development and tests.

Only non-secret settings are remotely accessible. This runtime does not start
connections or the monitor. It must not be enabled alongside a local GUI core
against the same profile: production single-owner migration is not done yet.
"""
from __future__ import annotations

import threading

from .core import ClientCore
from .service_app import snapshot_for_state

APP_SETTINGS = frozenset({'auto_connect', 'auto_reconnect'})


def validate_app_settings(changes: object) -> dict[str, bool]:
    if (type(changes) is not dict or not changes or set(changes) - APP_SETTINGS
            or any(type(value) is not bool for value in changes.values())):
        raise ValueError('invalid application settings')
    return dict(changes)


class ServiceApplication:
    """Own a single core and serialize all currently exposed operations."""

    def __init__(self, store):
        self._lock = threading.RLock()
        self._core = ClientCore(state_store=store)

    def snapshot(self) -> dict:
        with self._lock:
            return snapshot_for_state(self._core.state)

    def get_settings(self) -> dict[str, bool]:
        with self._lock:
            return {name: getattr(self._core.state, name) for name in sorted(APP_SETTINGS)}

    def update_settings(self, changes: object) -> dict[str, bool]:
        checked = validate_app_settings(changes)
        with self._lock:
            old = {name: getattr(self._core.state, name) for name in checked}
            for name, value in checked.items():
                setattr(self._core.state, name, value)
            try:
                self._core.save()
            except Exception:
                for name, value in old.items():
                    setattr(self._core.state, name, value)
                raise RuntimeError('application settings unavailable') from None
            return self.get_settings()
