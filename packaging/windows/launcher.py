"""Запуск GUI-клиента CSL-VPN из PyInstaller-сборки.

При первом запуске (нет client.json) открывается мастер установки:
адрес сервера → выпадающий список сетей → «＋ Новая сеть» → токен → протокол.
"""
from __future__ import annotations

import os
import sys
import traceback


def main() -> int:
    try:
        from cslvpn_client.gui import run
    except Exception:  # noqa: BLE001 — показываем ошибку в GUI, если возможно
        try:
            import tkinter.messagebox as mb

            mb.showerror("CSL-VPN", traceback.format_exc())
        except Exception:  # noqa: BLE001
            with open(os.path.join(os.getenv("TEMP", "."), "cslvpn-crash.log"), "w") as fh:
                fh.write(traceback.format_exc())
        return 1
    run(setup_only="--setup" in sys.argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
