"""Графический клиент CSL-VPN.

Интерфейс построен на PySide6 (Qt 6): он одинаково выглядит на Windows 10/11 и
Linux, даёт системный трей, свои виджеты (круглая кнопка, индикатор протоколов)
и не требует Tkinter. Консольный клиент (`cslvpn …`) от Qt не зависит.

Точка входа: `run()`; `python -m cslvpn_client --setup` открывает мастер
добавления сети.
"""
from __future__ import annotations

import sys

__all__ = ["run", "CslVpnApp"]


def run(setup_only: bool = False) -> None:
    try:
        from .ui.window import run as _run
    except ImportError as exc:  # PySide6 не установлен
        print("Для графического интерфейса нужен PySide6:\n"
              "    pip install PySide6-Essentials\n"
              "Консольный клиент доступен без него: cslvpn --help", file=sys.stderr)
        raise SystemExit(2) from exc
    _run(setup_only=setup_only)


def __getattr__(name: str):
    # Совместимость: старый код обращался к cslvpn_client.gui.CslVpnApp.
    if name == "CslVpnApp":
        from .ui.window import MainWindow

        return MainWindow
    raise AttributeError(name)
