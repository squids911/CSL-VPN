"""Графический клиент CSL-VPN.

Tkinter выбран намеренно: он входит в стандартную библиотеку Python, одинаково
выглядит и работает на Windows 10/11/Server и в Linux (Ubuntu / Rocky), не
требует внешних зависимостей и легко собирается в .exe / .deb / .rpm.

Экран установки/первого запуска:
  1. адрес сервера (по умолчанию https://v.csl.by);
  2. ВЫПАДАЮЩИЙ СПИСОК СЕТЕЙ (групп клиентов) с количеством устройств;
  3. кнопка «＋ Добавить новую сеть» — создание собственной сети с заявкой
     на одобрение администратором;
  4. токен-приглашение (если сеть закрытая) и выбор протокола.
Дальше — основной экран со статусом, трафиком и переключением протокола.
"""
from __future__ import annotations

import os
import queue
import subprocess
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from .core import ClientCore, Status, _softether_params, l2tp_config
from .settings import APP_NAME, PROTOCOLS, ClientState, data_dir, is_windows
from .tunnel import (SOFTETHER_WINDOWS_URL, WIREGUARD_WINDOWS_URL, dry_run, is_admin,
                     platform_banner, softether_vpncmd, wireguard_exe)

BG = "#0f151c"
BG2 = "#151d26"
FG = "#e6edf3"
MUTED = "#8b98a5"
ACCENT = "#2f9dff"
GREEN = "#2ecc8f"
RED = "#ef5b5b"




class CslVpnApp(tk.Tk):
    def __init__(self, state: ClientState | None = None, setup_only: bool = False):
        super().__init__()
        self.title(f"{APP_NAME} — защищённая сеть")
        self.geometry("760x620")
        self.minsize(700, 560)
        self.configure(bg=BG)
        self._queue: queue.Queue = queue.Queue()
        self.core = ClientCore(state=state)
        self.core.events.on_networks = lambda nets: self._queue.put(("networks", nets))
        self.core.events.on_status = lambda st: self._queue.put(("status", st))
        self.core.events.on_enrolled = lambda res: self._queue.put(("enrolled", res))
        self.core.events.on_error = lambda msg: self._queue.put(("error", msg))
        self.core.events.on_stats = lambda st: self._queue.put(("stats", st))
        self.networks: list[dict] = []
        self._build_styles()
        self._build_setup() if not self.core.state.enrolled else self._build_main()
        self._poll_queue()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        if not self.core.state.enrolled or setup_only:
            self.after(300, self._reload_networks)

    # ------------------------------------------------------------------ #
    # Стили
    # ------------------------------------------------------------------ #
    def _build_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=FG, fieldbackground=BG2,
                        bordercolor="#27313d", lightcolor=BG2, darkcolor=BG2)
        style.configure("TLabel", background=BG, foreground=FG, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", foreground=MUTED, font=("Segoe UI", 9))
        style.configure("H1.TLabel", font=("Segoe UI", 17, "bold"))
        style.configure("H2.TLabel", font=("Segoe UI", 11, "bold"))
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=BG2)
        style.configure("TButton", padding=(14, 8), font=("Segoe UI", 10))
        style.configure("Accent.TButton", background=ACCENT, foreground="#ffffff",
                        font=("Segoe UI", 10, "bold"))
        style.map("Accent.TButton", background=[("active", "#47b3ff")])
        style.configure("TCombobox", fieldbackground=BG2, background=BG2, foreground=FG,
                        arrowcolor=FG, padding=6)
        style.map("TCombobox", fieldbackground=[("readonly", BG2)])
        style.configure("TEntry", fieldbackground=BG2, foreground=FG, padding=6)
        style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=BG2,
                        bordercolor=BG2, lightcolor=ACCENT, darkcolor=ACCENT)

    def _card(self, parent) -> ttk.Frame:
        frame = ttk.Frame(parent, style="Card.TFrame", padding=16)
        return frame

    # ------------------------------------------------------------------ #
    # Экран установки / первого запуска
    # ------------------------------------------------------------------ #
    def _build_setup(self) -> None:
        self._clear()
        self.setup = ttk.Frame(self, padding=24)
        self.setup.pack(fill="both", expand=True)

        ttk.Label(self.setup, text="Подключение к сети CSL-VPN", style="H1.TLabel").pack(anchor="w")
        ttk.Label(self.setup, text="Выберите сеть из списка или создайте новую. "
                                   "Список загружается с сервера.",
                  style="Muted.TLabel").pack(anchor="w", pady=(4, 16))

        card = self._card(self.setup)
        card.pack(fill="x")

        ttk.Label(card, text="Сервер", style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        self.server_var = tk.StringVar(value=self.core.state.server)
        server_row = ttk.Frame(card, style="Card.TFrame")
        server_row.grid(row=1, column=0, sticky="ew", pady=(2, 12))
        ttk.Entry(server_row, textvariable=self.server_var, width=38).pack(side="left", fill="x", expand=True)
        ttk.Button(server_row, text="Обновить", command=self._reload_networks).pack(side="left", padx=(8, 0))

        ttk.Label(card, text="Группа клиентов (сеть)", style="Muted.TLabel").grid(row=2, column=0, sticky="w")
        net_row = ttk.Frame(card, style="Card.TFrame")
        net_row.grid(row=3, column=0, sticky="ew", pady=(2, 12))
        self.network_combo = ttk.Combobox(net_row, state="readonly", width=38)
        self.network_combo.pack(side="left", fill="x", expand=True)
        self.network_combo.bind("<<ComboboxSelected>>", lambda _e: self._on_network_selected())
        ttk.Button(net_row, text="＋ Новая сеть", command=self._open_new_network).pack(side="left", padx=(8, 0))

        self.network_hint = ttk.Label(card, text="", style="Muted.TLabel")
        self.network_hint.grid(row=4, column=0, sticky="w", pady=(0, 12))

        ttk.Label(card, text="Мастер-пароль сети", style="Muted.TLabel").grid(row=5, column=0, sticky="w")
        self.password_var = tk.StringVar()
        pwd_row = ttk.Frame(card, style="Card.TFrame")
        pwd_row.grid(row=6, column=0, sticky="ew", pady=(2, 6))
        ttk.Entry(pwd_row, textvariable=self.password_var, show="•", width=34).pack(
            side="left", fill="x", expand=True)
        ttk.Checkbutton(pwd_row, text="показать", command=self._toggle_password).pack(side="left", padx=(8, 0))

        ttk.Label(card, text="Код приглашения (альтернатива паролю)", style="Muted.TLabel").grid(row=7, column=0, sticky="w")
        self.token_var = tk.StringVar(value=self.core.state.invite_token)
        ttk.Entry(card, textvariable=self.token_var, width=44).grid(row=8, column=0, sticky="ew", pady=(2, 12))

        ttk.Label(card, text="Протокол подключения", style="Muted.TLabel").grid(row=9, column=0, sticky="w")
        self.protocol_var = tk.StringVar(value=PROTOCOLS[0][1])
        self.protocol_combo = ttk.Combobox(card, state="readonly", values=[p[1] for p in PROTOCOLS])
        self.protocol_combo.current(0)
        self.protocol_combo.grid(row=10, column=0, sticky="ew", pady=(2, 4))

        ttk.Label(card, text="E-mail (для учёта устройств, необязательно)", style="Muted.TLabel").grid(row=11, column=0, sticky="w", pady=(8, 0))
        self.email_var = tk.StringVar(value=self.core.state.email)
        ttk.Entry(card, textvariable=self.email_var, width=44).grid(row=12, column=0, sticky="ew", pady=(2, 0))
        card.columnconfigure(0, weight=1)

        # Что нужно доустановить: WireGuard for Windows и права администратора.
        self.env_notice = ttk.Frame(self.setup)
        self.env_notice.pack(fill="x", pady=(14, 0))
        self._refresh_env_notice()

        actions = ttk.Frame(self.setup)
        actions.pack(fill="x", pady=(20, 0))
        self.enroll_btn = ttk.Button(actions, text="Зарегистрировать и подключиться",
                                     style="Accent.TButton", command=self._do_enroll)
        self.enroll_btn.pack(side="left")
        ttk.Button(actions, text="Выход", command=self._on_close).pack(side="right")

        self.setup_status = ttk.Label(self.setup, text="Готово к работе" if dry_run() else "", style="Muted.TLabel")
        self.setup_status.pack(anchor="w", pady=(14, 0))
        ttk.Label(self.setup, text=platform_banner() + f" · профили: {data_dir()}",
                  style="Muted.TLabel").pack(anchor="w", side="bottom")

    def _refresh_env_notice(self) -> None:
        """Показать, чего не хватает для подключения (права, WireGuard)."""
        if not hasattr(self, "env_notice"):
            return
        for child in self.env_notice.winfo_children():
            child.destroy()
        if dry_run():
            ttk.Label(self.env_notice, text="Режим проверки (CSLVPN_DRY_RUN=1): туннель не поднимается.",
                      style="Muted.TLabel").pack(anchor="w")
            return
        if not is_admin():
            row = ttk.Frame(self.env_notice)
            row.pack(fill="x")
            ttk.Label(row, text="⚠  Нужны права администратора — иначе туннель не создастся.",
                      foreground="#e8b339").pack(side="left")
            ttk.Button(row, text="Перезапустить от администратора",
                       command=self._relaunch_as_admin).pack(side="left", padx=(8, 0))
        if is_windows() and not wireguard_exe():
            row = ttk.Frame(self.env_notice)
            row.pack(fill="x", pady=(4, 0))
            ttk.Label(row, text="⚠  WireGuard for Windows не найден (нужен для протокола WireGuard).",
                      foreground="#e8b339").pack(side="left")
            ttk.Button(row, text="Установить", command=self._download_wireguard).pack(
                side="left", padx=(8, 0))
            ttk.Button(row, text="Открыть сайт",
                       command=lambda: self._open_url(WIREGUARD_WINDOWS_URL)).pack(
                side="left", padx=(6, 0))
        if is_windows() and not softether_vpncmd():
            row = ttk.Frame(self.env_notice)
            row.pack(fill="x", pady=(4, 0))
            ttk.Label(row, text="⚠  SoftEther VPN Client не найден (нужен для SSTP/SE-UDP/OpenVPN;"
                                " L2TP/WireGuard работают без него).",
                      foreground="#e8b339").pack(side="left")
            ttk.Button(row, text="Установить", command=self._download_softether).pack(
                side="left", padx=(8, 0))

    def _open_url(self, url: str) -> None:
        import webbrowser

        webbrowser.open(url)

    def _relaunch_as_admin(self) -> None:
        """Перезапуск клиента с правами администратора (UAC)."""
        if not is_windows():
            messagebox.showinfo(APP_NAME, "Запустите клиент через sudo.")
            return
        import subprocess
        import sys

        exe = sys.executable
        params = " ".join(sys.argv[1:]) if getattr(sys, "frozen", False) else ""
        target = exe if getattr(sys, "frozen", False) else f'"{exe}"'
        if not getattr(sys, "frozen", False):
            target = f'"{exe}" -m cslvpn_client'
        try:
            subprocess.Popen(["powershell", "-NoProfile", "-Command",
                              f"Start-Process -Verb RunAs -FilePath {target}"
                              + (f" -ArgumentList '{params}'" if params else "")])
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(APP_NAME, f"Не удалось перезапустить: {exc}")
            return
        self.destroy()

    def _download_wireguard(self) -> None:
        """Скачать и установить WireGuard for Windows (MSI) с прогрессом."""
        if not is_windows():
            messagebox.showinfo(APP_NAME, "Откройте https://www.wireguard.com/install/")
            return
        url = "https://download.wireguard.com/windows-client/wireguard-amd64-0.5.3.msi"
        target = Path(os.getenv("TEMP", ".")) / "wireguard-amd64.msi"

        def worker():
            try:
                import urllib.request

                urllib.request.urlretrieve(url, target)
                subprocess.run(["msiexec", "/i", str(target), "/qn", "/norestart"],
                               check=True, timeout=600)
                self._queue.put(("info", "WireGuard установлен. Нажмите «Подключиться»."))
            except Exception as exc:  # noqa: BLE001
                self._queue.put(("error", f"Не удалось установить WireGuard: {exc}"))
            finally:
                self._queue.put(("refresh_env", None))

        threading.Thread(target=worker, daemon=True).start()
        self._set_setup_status("Скачиваю WireGuard (около 10 МБ) и устанавливаю…")

    def _download_softether(self) -> None:
        """Скачать и запустить официальный установщик SoftEther VPN Client.

        Тихих ключей у него нет (см. issue SoftEtherVPN/SoftEtherVPN#195), поэтому
        запускаем интерактивно и ждём завершения, после чего обновляем состояние.
        """
        if not is_windows():
            messagebox.showinfo(APP_NAME, "Установите пакет softether-vpnclient из репозитория.")
            return
        if not is_admin():
            messagebox.showwarning(
                APP_NAME,
                "Для установки нужны права администратора — перезапустите клиент от имени администратора.",
            )
            return
        target = Path(os.getenv("TEMP", ".")) / "softether-vpnclient.exe"

        def worker():
            try:
                import urllib.request

                self._queue.put(("note", "Скачиваю SoftEther VPN Client (~56 МБ)…"))
                urllib.request.urlretrieve(SOFTETHER_WINDOWS_URL, target)
                self._queue.put(("note", "Запускаю установщик SoftEther — пройдите мастер…"))
                subprocess.run([str(target)], check=False, timeout=1800)
                if softether_vpncmd():
                    self._queue.put(("info", "SoftEther VPN Client установлен. Нажмите «Подключиться»."))
                else:
                    self._queue.put(("error", "Установщик завершён, но vpncmd.exe не найден — "
                                              "проверьте установку SoftEther VPN Client."))
            except Exception as exc:  # noqa: BLE001
                self._queue.put(("error", f"Не удалось установить SoftEther: {exc}"))
            finally:
                self._queue.put(("refresh_env", None))

        threading.Thread(target=worker, daemon=True).start()
        self._set_setup_status("Скачиваю SoftEther VPN Client…")

    def _reload_networks(self) -> None:
        self.core.set_server(self.server_var.get())
        self._set_setup_status("Загружаю список сетей…")

        def worker():
            try:
                self.core.load_networks()
            except Exception as exc:  # noqa: BLE001
                self._queue.put(("error", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_networks(self, nets: list[dict]) -> None:
        self.networks = nets
        labels = [f"{n['name']}  ·  {n['cidr']}  ·  устройств: {n['members']}" for n in nets]
        combo = getattr(self, "network_combo", None)
        if combo is None:
            return
        combo["values"] = labels
        if labels and not combo.current() >= 0:
            combo.current(0)
            self._on_network_selected()
        self._set_setup_status(f"Доступно сетей: {len(nets)}")

    def _selected_network(self) -> dict | None:
        idx = self.network_combo.current()
        return self.networks[idx] if 0 <= idx < len(self.networks) else None

    def _on_network_selected(self) -> None:
        net = self._selected_network()
        if not net:
            return
        pw_hint = ""
        if net.get("requires_password"):
            pw_hint = f"  ·  пароль сети: {net.get('password_hint') or 'у администратора'}"
        self.network_hint.configure(
            text=f"{net['description']}  ·  протоколы: {len(net['protocols'])}  ·  "
                 f"онлайн: {net['online']}{pw_hint}"
        )
        available = [p for p in PROTOCOLS if p[0] in net["protocols"]]
        if available:
            self.protocol_combo["values"] = [p[1] for p in available]
            self.protocol_combo.current(0)
            self._protocol_values = available

    def _selected_protocol(self) -> str:
        idx = self.protocol_combo.current()
        avail = getattr(self, "_protocol_values", PROTOCOLS)
        return avail[idx][0] if 0 <= idx < len(avail) else "wireguard"

    def _do_enroll(self) -> None:
        net = self._selected_network()
        if not net:
            messagebox.showwarning(APP_NAME, "Выберите сеть из списка")
            return
        self.enroll_btn.configure(state="disabled", text="Регистрация…")
        self._set_setup_status("Регистрирую устройство на сервере…")
        token = self.token_var.get().strip()
        password = self.password_var.get() if hasattr(self, "password_var") else ""
        proto = self._selected_protocol()
        email = self.email_var.get().strip()

        def worker():
            try:
                self.core.enroll(net["slug"], proto, token=token, email=email,
                                 master_password=password)
                self._queue.put(("enrolled", None))
            except Exception as exc:  # noqa: BLE001
                self._queue.put(("error", str(exc)))
            finally:
                self._queue.put(("enable_enroll", None))

        threading.Thread(target=worker, daemon=True).start()

    def _toggle_password(self) -> None:
        entries = [w for w in self.setup.winfo_children()]
        for row in entries:
            for child in getattr(row, "winfo_children", lambda: [])():
                for w in getattr(child, "winfo_children", lambda: [])():
                    if w.winfo_class() == "TEntry":
                        cur = w.cget("show")
                        w.configure(show="" if cur else "•")

    def _open_new_network(self) -> None:
        win = tk.Toplevel(self)
        win.title("Новая сеть")
        win.configure(bg=BG)
        win.geometry("460x360")
        win.transient(self)
        frame = ttk.Frame(win, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Создать новую сеть клиентов", style="H2.TLabel").pack(anchor="w")
        ttk.Label(frame, text="Заявка уходит администратору CSL-VPN; после одобрения сеть "
                              "появится в выпадающем списке и вам будет выдан код приглашения.",
                  style="Muted.TLabel", wraplength=400).pack(anchor="w", pady=(4, 14))

        fields = {}
        for key, label, default in (
            ("name", "Название сети", ""),
            ("cidr", "Подсеть IPv4", "10.100.0.0/24"),
            ("description", "Назначение", ""),
            ("email", "Контактный e-mail", self.email_var.get() if hasattr(self, "email_var") else ""),
        ):
            ttk.Label(frame, text=label, style="Muted.TLabel").pack(anchor="w", pady=(6, 0))
            var = tk.StringVar(value=default)
            ttk.Entry(frame, textvariable=var).pack(fill="x")
            fields[key] = var

        def submit():
            values = {k: v.get().strip() for k, v in fields.items()}
            if not values["name"] or not values["cidr"]:
                messagebox.showwarning(APP_NAME, "Заполните название и подсеть")
                return
            try:
                res = self.core.request_network(values["name"], values["cidr"],
                                                values["description"], values["email"])
                messagebox.showinfo(APP_NAME, res.get("message", "Заявка отправлена"))
                win.destroy()
                self._reload_networks()
            except Exception as exc:  # noqa: BLE001
                messagebox.showerror(APP_NAME, str(exc))

        ttk.Button(frame, text="Отправить заявку", style="Accent.TButton", command=submit).pack(
            anchor="w", pady=(16, 0))
        win.grab_set()

    def _set_setup_status(self, text: str) -> None:
        if hasattr(self, "setup_status"):
            self.setup_status.configure(text=text)

    # ------------------------------------------------------------------ #
    # Основной экран
    # ------------------------------------------------------------------ #
    def _build_main(self) -> None:
        self._clear()
        st = self.core.state
        root = ttk.Frame(self, padding=24)
        root.pack(fill="both", expand=True)

        head = ttk.Frame(root)
        head.pack(fill="x")
        ttk.Label(head, text=f"{APP_NAME}", style="H1.TLabel").pack(side="left")
        ttk.Button(head, text="Сменить сеть", command=self._switch_network).pack(side="right")
        ttk.Button(head, text="Настройки", command=self._show_settings).pack(side="right", padx=(0, 8))
        ttk.Button(head, text="Android (QR)", command=self._show_android).pack(side="right", padx=(0, 8))
        if is_windows():
            ttk.Button(head, text="L2TP для Windows", command=self._show_native_l2tp).pack(
                side="right", padx=(0, 8))

        card = self._card(root)
        card.pack(fill="x", pady=(16, 12))
        ttk.Label(card, text=st.network_name, style="H2.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(card, text=f"{st.server}", style="Muted.TLabel").grid(row=1, column=0, sticky="w")
        self.status_label = ttk.Label(card, text="Не подключено", style="H2.TLabel")
        self.status_label.grid(row=2, column=0, sticky="w", pady=(14, 0))
        self.ip_label = ttk.Label(card, text=f"IP в сети: {st.vpn_ip}", style="Muted.TLabel")
        self.ip_label.grid(row=3, column=0, sticky="w")
        self.traffic_label = ttk.Label(card, text="↓ 0 Б   ↑ 0 Б", style="Muted.TLabel")
        self.traffic_label.grid(row=4, column=0, sticky="w")
        card.columnconfigure(0, weight=1)

        proto_row = ttk.Frame(root)
        proto_row.pack(fill="x", pady=(0, 12))
        ttk.Label(proto_row, text="Протокол:", style="Muted.TLabel").pack(side="left")
        self.main_proto_var = tk.StringVar(value=self._proto_label(st.protocol))
        self.main_proto_combo = ttk.Combobox(proto_row, state="readonly",
                                             values=[p[1] for p in PROTOCOLS], width=42,
                                             textvariable=self.main_proto_var)
        self.main_proto_combo.pack(side="left", padx=(8, 0))
        ttk.Button(proto_row, text="Применить и переподключиться",
                   command=self._switch_protocol).pack(side="left", padx=(8, 0))

        actions = ttk.Frame(root)
        actions.pack(fill="x", pady=(6, 0))
        self.connect_btn = ttk.Button(actions, text="Подключиться", style="Accent.TButton",
                                      command=self._toggle_connection)
        self.connect_btn.pack(side="left")
        self.progress = ttk.Progressbar(actions, mode="indeterminate", length=220)
        self.progress.pack(side="left", padx=(14, 0))
        self.connected = False

        log_card = self._card(root)
        log_card.pack(fill="both", expand=True, pady=(16, 0))
        ttk.Label(log_card, text="Сведения о профиле", style="Muted.TLabel").pack(anchor="w")
        self.info_text = tk.Text(log_card, height=7, bg="#0b1016", fg=MUTED, relief="flat",
                                 font=("Consolas", 9), insertbackground=FG, wrap="word")
        self.info_text.pack(fill="both", expand=True, pady=(8, 0))
        self._fill_info()

        ttk.Label(root, text=platform_banner(), style="Muted.TLabel").pack(anchor="w", pady=(10, 0))

    def _proto_label(self, key: str) -> str:
        for k, label in PROTOCOLS:
            if k == key:
                return label
        return PROTOCOLS[0][1]

    def _fill_info(self) -> None:
        st = self.core.state
        lines = [
            f"Устройство: {st.network_slug or '—'} / member_id={st.member_id}",
            f"Адрес в сети: {st.vpn_ip or '—'}",
            f"Протокол: {st.protocol}",
            f"Протоколы сети: {', '.join(st.configs.keys()) or '—'}",
            f"Активный протокол: {st.protocol}",
            f"Профили сохранены в: {data_dir()}",
        ]
        self.info_text.configure(state="normal")
        self.info_text.delete("1.0", "end")
        self.info_text.insert("1.0", "\n".join(lines))
        self.info_text.configure(state="disabled")

    def _toggle_connection(self) -> None:
        if self.connected:
            self.core.disconnect()
            self.connected = False
            self.connect_btn.configure(text="Подключиться")
            self.status_label.configure(text="Не подключено", foreground=FG)
            return
        problems = self.core.preflight()
        if problems:
            if messagebox.askyesno(APP_NAME, "Перед подключением:\n\n" + "\n".join(problems)
                                   + "\n\nПродолжить всё равно?" ):
                pass
            else:
                return
        self.connect_btn.configure(state="disabled")
        self.progress.start(12)
        self.status_label.configure(text="Подключение…", foreground=ACCENT)

        def worker():
            self.core.connect()
            self._queue.put(("connect_done", None))

        threading.Thread(target=worker, daemon=True).start()

    def _switch_protocol(self) -> None:
        idx = self.main_proto_combo.current()
        proto = PROTOCOLS[idx][0]
        if proto == self.core.state.protocol:
            return
        self.core.state.protocol = proto
        self.core.state.save()
        self._fill_info()
        if self.connected:
            self.core.disconnect()
            self.connected = False
            self.connect_btn.configure(text="Подключиться")
        messagebox.showinfo(APP_NAME, f"Протокол переключён на {proto}. Нажмите «Подключиться».")

    def _show_settings(self) -> None:
        win = tk.Toplevel(self)
        win.title("Настройки")
        win.configure(bg=BG)
        frame = ttk.Frame(win, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Сервер", style="Muted.TLabel").pack(anchor="w")
        srv = tk.StringVar(value=self.core.state.server)
        ttk.Entry(frame, textvariable=srv).pack(fill="x", pady=(2, 12))
        auto = tk.BooleanVar(value=self.core.state.auto_connect)
        ttk.Checkbutton(frame, text="Подключаться при старте системы", variable=auto).pack(anchor="w")

        def save():
            self.core.set_server(srv.get())
            self.core.state.auto_connect = auto.get()
            self.core.state.save()
            win.destroy()

        ttk.Button(frame, text="Сохранить", style="Accent.TButton", command=save).pack(anchor="w", pady=(16, 0))

    def _show_android(self) -> None:
        win = tk.Toplevel(self)
        win.title("Android · параметры подключения")
        win.configure(bg=BG)
        win.geometry("620x560")
        frame = ttk.Frame(win, padding=18)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Подключение Android", style="H2.TLabel").pack(anchor="w")
        text = tk.Text(frame, bg="#0b1016", fg=FG, relief="flat", font=("Consolas", 10),
                       wrap="word", insertbackground=FG)
        text.pack(fill="both", expand=True, pady=(10, 10))

        def fill():
            try:
                data = self.core.android_provisioning()
            except Exception as exc:  # noqa: BLE001
                text.insert("1.0", f"Не удалось получить данные: {exc}")
                return
            lines = ["Способы подключения Android:", ""]
            for key, p in data.get("protocols", {}).items():
                lines.append(f"[{p.get('label', key)}]")
                for field in ("host", "port", "username", "password", "psk", "type", "note"):
                    if p.get(field):
                        lines.append(f"  {field}: {p[field]}")
                lines.append("")
            lines.append("WireGuard: импортируйте .conf или отсканируйте QR в панели "
                         f"({data.get('network', {}).get('name', '')}).")
            text.insert("1.0", "\n".join(lines))

        def export():
            try:
                written = self.core.export_android()
                messagebox.showinfo(APP_NAME, "Файлы для Android:\n" + "\n".join(written.values()))
            except Exception as exc:  # noqa: BLE001
                messagebox.showerror(APP_NAME, str(exc))

        btn = ttk.Frame(frame)
        btn.pack(fill="x")
        ttk.Button(btn, text="Обновить", command=lambda: (text.delete("1.0", "end"), fill())).pack(side="left")
        ttk.Button(btn, text="Выгрузить .conf и параметры", style="Accent.TButton",
                   command=export).pack(side="left", padx=(8, 0))
        ttk.Button(btn, text="Закрыть", command=win.destroy).pack(side="right")
        fill()

    def _show_native_l2tp(self) -> None:
        """Параметры нативного L2TP/IPsec: «подключиться без установки клиента».

        Показывает поля (сервер/логин/пароль/PSK) и копирует их одной кнопкой,
        плюс кнопку «Подключить системным VPN Windows».
        """
        win = tk.Toplevel(self)
        win.title("L2TP/IPsec для Windows")
        win.configure(bg=BG)
        win.geometry("620x460")
        frame = ttk.Frame(win, padding=18)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="L2TP/IPsec (без установки клиента)", style="H2.TLabel").pack(anchor="w")
        ttk.Label(frame, text="Windows 10/11/Server: Параметры → Сеть → VPN → Добавить → "
                              "L2TP/IPsec с предварительным ключом (PSK). Или нажмите «Подключить» — клиент создаст "
                              "подключение сам (нужны права администратора).",
                  style="Muted.TLabel", wraplength=560).pack(anchor="w", pady=(4, 10))

        params = _softether_params(
            (l2tp_config(self.core.state.configs)[1] or {}).get("config", "")
        )
        rows = [
            ("Сервер", params.get("host", "")),
            ("Пользователь", params.get("username", "")),
            ("Пароль", params.get("password", "")),
            ("IPsec PSK", params.get("presharedkey") or params.get("psk", "")),
            ("Подсеть сети", self.core.state.network_cidr or "10.255.0.0/16"),
        ]
        text = tk.Text(frame, bg="#0b1016", fg=FG, relief="flat", font=("Consolas", 10),
                       height=8, wrap="word", insertbackground=FG)
        text.pack(fill="both", expand=True)
        text.insert("1.0", "\n".join(f"{k}: {v or '—'}" for k, v in rows))

        def copy_all() -> None:
            self.clipboard_clear()
            self.clipboard_append("\n".join(f"{k}: {v}" for k, v in rows if v))
            messagebox.showinfo(APP_NAME, "Параметры скопированы в буфер обмена.")

        def connect_native() -> None:
            try:
                key, cfg = l2tp_config(self.core.state.configs)
                if not cfg:
                    self.core.refresh_config()
                    key, cfg = l2tp_config(self.core.state.configs)
                if not cfg:
                    raise RuntimeError("Сервер не выдал профиль L2TP/IPsec")
                self.core.state.protocol = key
                self.core.state.save()
            except Exception as exc:  # noqa: BLE001
                messagebox.showerror(APP_NAME, str(exc))
                return
            st = self.core.connect()
            messagebox.showinfo(APP_NAME, st.text + (("\n" + st.detail) if st.detail else ""))

        btn = ttk.Frame(frame)
        btn.pack(fill="x", pady=(10, 0))
        ttk.Button(btn, text="Скопировать", command=copy_all).pack(side="left")
        ttk.Button(btn, text="Подключить системным VPN", style="Accent.TButton",
                   command=connect_native).pack(side="left", padx=(8, 0))
        ttk.Button(btn, text="Закрыть", command=win.destroy).pack(side="right")

    def _switch_network(self) -> None:
        self.core.disconnect()
        self.connected = False
        self._build_setup()
        self._reload_networks()

    # ------------------------------------------------------------------ #
    # Очередь событий из рабочих потоков в UI-поток
    # ------------------------------------------------------------------ #
    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                if kind == "networks":
                    self._on_networks(payload)
                elif kind == "status" and isinstance(payload, Status):
                    self._apply_status(payload)
                elif kind == "enrolled":
                    self.connected = False
                    self._build_main()
                elif kind == "error":
                    self._set_setup_status(f"Ошибка: {payload}")
                    if hasattr(self, "progress"):
                        self.progress.stop()
                    if hasattr(self, "connect_btn"):
                        self.connect_btn.configure(state="normal")
                    if hasattr(self, "status_label"):
                        self.status_label.configure(text="Ошибка подключения", foreground=RED)
                    messagebox.showerror(APP_NAME, payload)
                elif kind == "stats":
                    self._apply_stats(payload)
                elif kind == "enable_enroll":
                    if hasattr(self, "enroll_btn"):
                        self.enroll_btn.configure(state="normal", text="Зарегистрировать и подключиться")
                elif kind == "note":
                    # текст прогресса из рабочего потока (очередь → UI-поток)
                    self._set_setup_status(str(payload))
                elif kind == "info":
                    messagebox.showinfo(APP_NAME, payload)
                    self._set_setup_status(str(payload))
                elif kind == "refresh_env":
                    self._refresh_env_notice()
                elif kind == "connect_done":
                    if hasattr(self, "progress"):
                        self.progress.stop()
                    if hasattr(self, "connect_btn"):
                        self.connect_btn.configure(state="normal")
        except queue.Empty:
            pass
        self.after(200, self._poll_queue)

    def _apply_status(self, st: Status) -> None:
        if not hasattr(self, "status_label"):
            self._set_setup_status(st.text)
            return
        color = {"connected": GREEN, "error": RED, "connecting": ACCENT}.get(st.state, FG)
        self.status_label.configure(text=st.text, foreground=color)
        if st.detail and hasattr(self, "info_text"):
            self.info_text.configure(state="normal")
            self.info_text.insert("end", "\n" + st.detail)
            self.info_text.see("end")
            self.info_text.configure(state="disabled")
        if st.state == "connected":
            self.connected = True
            self.connect_btn.configure(text="Отключиться", state="normal")
        elif st.state in {"idle", "error"}:
            self.connected = False
            self.connect_btn.configure(text="Подключиться", state="normal")

    def _apply_stats(self, stats: dict) -> None:
        if not hasattr(self, "traffic_label"):
            return
        self.traffic_label.configure(
            text=f"↓ {_human(stats.get('rx', 0))}   ↑ {_human(stats.get('tx', 0))}"
                 + (f"   ·   {stats.get('endpoint')}" if stats.get("endpoint") else "")
        )

    # ------------------------------------------------------------------ #
    def _clear(self) -> None:
        for child in self.winfo_children():
            child.destroy()

    def _on_close(self) -> None:
        try:
            if getattr(self, "connected", False):
                self.core.disconnect()
        finally:
            self.destroy()


def _human(n: int | float) -> str:
    n = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} ТБ"


def run(setup_only: bool = False) -> None:
    app = CslVpnApp(setup_only=setup_only)
    app.mainloop()


if __name__ == "__main__":
    run()
