"""Smoke-прогон GUI-клиента без дисплея.

Зачем: Tkinter-интерфейс нельзя проверить юнит-тестами «в лоб» — окно просто не
создаётся без дисплея. Этот скрипт подменяет tkinter заглушками и создаёт все
окна, которые видит пользователь (мастер установки, главный экран, L2TP, Android,
настройки). Ловит опечатки, битые импорты и ошибки конструирования виджетов.

Запуск:
    CSLVPN_DRY_RUN=1 CSLVPN_CLIENT_DATA=/tmp/cslvpn-gui-smoke \
        python3 scripts/smoke_gui.py
"""
from __future__ import annotations

import os
import queue
import sys
import types
from pathlib import Path


class _Widget:
    """Универсальная заглушка tkinter-виджета: принимает всё, возвращает себя."""

    def __init__(self, *args, **kwargs):
        # важно: имя _children НЕ должно совпадать с атрибутом класса-списка,
        # поэтому храним в object.__setattr__ со «своим» именем
        object.__setattr__(self, "_kids", [])
        self._kwargs = kwargs
        self._text = kwargs.get("text", "")

    # конструирование/размещение
    def pack(self, *a, **k):
        return None

    def grid(self, *a, **k):
        return None

    def place(self, *a, **k):
        return None

    def pack_forget(self, *a, **k):
        return None

    def winfo_children(self):
        return list(getattr(self, "_kids", []))

    def winfo_class(self):
        return type(self).__name__

    # свойства
    def configure(self, *a, **k):
        if "text" in k:
            self._text = k["text"]
        return None

    config = configure

    def cget(self, key, *a):
        return self._kwargs.get(key, "")

    def __setitem__(self, key, value):
        self._kwargs[key] = value

    def __getitem__(self, key):
        return self._kwargs.get(key, "")

    # текст
    def insert(self, index, text):
        self._text = f"{self._text}{text}"

    def delete(self, *a):
        self._text = ""

    def get(self, *a):
        return self._kwargs.get("textvariable_value", "")

    def see(self, *a):
        return None

    def focus_set(self, *a):
        return None

    # переменные Tk
    def set(self, *a):
        return None

    def trace_add(self, *a):
        return None

    # прочее поведение
    def __getattr__(self, item):
        return lambda *a, **k: None


def _module(name: str, attrs: list[str], base=_Widget) -> types.ModuleType:
    mod = types.ModuleType(name)
    for attr in attrs:
        setattr(mod, attr, type(attr, (base,), {}))
    return mod


def install_tk_stubs() -> dict:
    """Подменяет tkinter/ttk/messagebox заглушками; возвращает журнал диалогов."""
    dialogs: list[tuple[str, tuple]] = []

    tk = _module("tkinter", ["Tk", "Toplevel", "StringVar", "BooleanVar", "IntVar",
                             "Text", "Frame", "Label", "Canvas"])
    ttk = _module("tkinter.ttk", ["Frame", "Label", "Button", "Entry", "Combobox",
                                  "Checkbutton", "Progressbar", "Style", "Treeview",
                                  "Notebook", "Scrollbar", "Separator", "Labelframe"])

    class _Style(_Widget):
        def theme_use(self, *a, **k):
            return None

        def configure(self, *a, **k):
            return None

        map = configure

    ttk.Style = _Style

    messagebox = types.ModuleType("tkinter.messagebox")
    for name in ("showinfo", "showerror", "showwarning"):
        setattr(messagebox, name, lambda *a, _n=name, **k: dialogs.append((_n, a)))
    messagebox.askyesno = lambda *a, **k: (dialogs.append(("askyesno", a)) or True)

    tk.ttk = ttk
    tk.messagebox = messagebox
    sys.modules["tkinter"] = tk
    sys.modules["tkinter.ttk"] = ttk
    sys.modules["tkinter.messagebox"] = messagebox
    return {"dialogs": dialogs}


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "client"))
    os.environ.setdefault("CSLVPN_DRY_RUN", "1")
    os.environ.setdefault("CSLVPN_CLIENT_DATA", "/tmp/cslvpn-gui-smoke")

    journal = install_tk_stubs()

    from cslvpn_client.core import ClientCore
    from cslvpn_client.gui import CslVpnApp
    from cslvpn_client.settings import ClientState

    state = ClientState(server=os.getenv("CSLVPN_SMOKE_SERVER", "https://v.csl.by"))
    core = ClientCore(state=state)

    # 1) окно первого запуска
    app = object.__new__(CslVpnApp)
    app.core = core
    app.networks = []
    app._kids = []                 # без tk.Tk.__init__ списка виджетов нет
    app._queue = queue.Queue()
    app._build_setup()
    print("✔ экран установки построен")

    # 2) главный экран с «пустым» профилем (как у нового устройства)
    state.member_id, state.agent_token = 1, "smoke"
    state.network_name, state.network_slug = "Смоук", "smoke"
    state.vpn_ip, state.network_cidr = "10.255.0.2", "10.255.0.0/24"
    state.configs = {"l2tp-ipsec": {"config": "Server=v.csl.by\nUsername=u\nPassword=p\nPreSharedKey=k\n"}}
    app._build_main()
    print("✔ главный экран построен")

    # 3) список сетей: подстановка значений в combobox и выбор сети
    class _Combo(_Widget):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self._idx = -1
            self._vals: list = []

        def __setitem__(self, key, value):
            if key == "values":
                self._vals = list(value)

        def __getitem__(self, key):
            return self._vals

        def current(self, idx=None):
            if idx is None:
                return self._idx
            self._idx = idx
            return idx

        def bind(self, *a, **k):
            return None

    app.network_combo = _Combo()
    app._on_networks([
        {"slug": "ofis", "name": "Офис", "cidr": "10.255.0.0/24", "members": 3,
         "online": 1, "protocols": ["wireguard", "l2tp-ipsec"], "requires_password": True,
         "password_hint": "у админа", "description": "Офисная сеть"},
    ])
    print("✔ список сетей подставлен в выпадающий список:", app.network_combo["values"])

    # диалоги, которые открываются кнопками
    app._show_native_l2tp()
    print("✔ окно «L2TP для Windows» построено")
    app._show_settings()
    print("✔ окно настроек построено")

    # 4) Android-окно без сети (должно не падать, а показать ошибку)
    app._show_android()
    print("✔ окно «Android (QR)» построено")

    # 5) предупреждения об окружении
    app._refresh_env_notice()
    print("✔ блок проверок окружения обновляется")

    print(f"\nGUI smoke: OK (диалогов вызвано: {len(journal['dialogs'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
