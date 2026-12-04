"""CLI-клиент CSL-VPN (Linux/Windows, без GUI — для серверов и автоматизации).

Примеры:
  cslvpn networks                     список сетей
  cslvpn enroll --network ofis-minsk --protocol wireguard
  cslvpn connect                      подключить туннель и держать сессию
  cslvpn status                       состояние и статистика
  cslvpn disconnect                   отключить
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path

from .api import ApiError
from .core import ClientCore
from .settings import APP_NAME, ClientState, data_dir
from .tunnel import WIREGUARD_WINDOWS_URL, platform_banner

WIREGUARD_HINT = f"скачайте {WIREGUARD_WINDOWS_URL} (wireguard-amd64.msi)"


def _print_json(data) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cslvpn", description=f"{APP_NAME} — клиент командной строки")
    p.add_argument("--server", help="адрес сервера, например https://v.csl.by")
    p.add_argument("--json", action="store_true", help="вывод в JSON")
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("networks", help="показать доступные сети")
    sub.add_parser("status", help="состояние устройства")

    e = sub.add_parser("enroll", help="зарегистрировать устройство в сети")
    e.add_argument("--network", required=True, help="slug сети")
    e.add_argument("--protocol", default="wireguard")
    e.add_argument("--password", default="", help="мастер-пароль сети")
    e.add_argument("--token", default="", help="код приглашения (альтернатива паролю)")
    e.add_argument("--email", default="")
    e.add_argument("--android", action="store_true", help="профиль для Android (сохраняет .conf)")
    e.add_argument("--device-os", default="",
                   help="переопределить тип ОС: android/windows/linux")
    e.add_argument("--windows", action="store_true",
                   help="то же, что --device-os windows (профили для Windows-клиента)")

    c = sub.add_parser("connect", help="подключить туннель")
    c.add_argument("--protocol", default=None)
    c.add_argument("--foreground", action="store_true", help="держать процесс и слать heartbeat")

    sub.add_parser("disconnect", help="отключить туннель")
    sub.add_parser("config", help="показать конфигурации профилей")

    n = sub.add_parser("request-network", help="заявка на создание новой сети")
    n.add_argument("--name", required=True)
    n.add_argument("--cidr", required=True)
    n.add_argument("--description", default="")
    n.add_argument("--email", default="")

    s = sub.add_parser("setup", help="интерактивный мастер первичной настройки")
    s.add_argument("--network", default=None)
    s.add_argument("--protocol", default="wireguard")
    s.add_argument("--password", default="")
    s.add_argument("--token", default="")

    sub.add_parser("doctor", help="проверка окружения: права, WireGuard, сервер, профиль")

    l = sub.add_parser("l2tp", help="параметры L2TP/IPsec для системного VPN (можно без клиента)")
    l.add_argument("--out", default=None, help="каталог для файла параметров")

    a = sub.add_parser("android", help="параметры подключения Android и QR (сохраняет файлы)")
    a.add_argument("--out", default=None, help="каталог для .conf и параметров")
    return p


def cmd_setup(core: ClientCore, args) -> int:
    print(f"{APP_NAME} · {platform_banner()}")
    print(f"Сервер: {core.state.server}\n")
    nets = core.load_networks()
    if not nets:
        print("На сервере нет доступных сетей.")
        return 1
    print("Доступные группы клиентов (сети):")
    for i, n in enumerate(nets, 1):
        lock = "🔒" if n.get("requires_password") else "  "
        print(f"  {i}. {lock} {n['name']:<22} {n['cidr']:<16} устройств: {n['members']:<4} "
              f"онлайн: {n['online']}")
    print("  0. Создать новую сеть")
    choice = args.network
    if not choice:
        choice = input("\nВыберите номер сети [1]: ").strip() or "1"
    if choice.isdigit():
        idx = int(choice)
        if idx == 0:
            name = input("Название новой сети: ").strip()
            cidr = input("Подсеть IPv4 [10.100.0.0/24]: ").strip() or "10.100.0.0/24"
            email = input("Контактный e-mail: ").strip()
            _print_json(core.request_network(name, cidr, "", email))
            return 0
        if not 1 <= idx <= len(nets):
            print("Неверный номер")
            return 2
        selected = nets[idx - 1]
    else:
        selected = next((n for n in nets if n["slug"] == choice), None)
        if not selected:
            print(f"Сеть {choice} не найдена")
            return 2
    proto = args.protocol or "wireguard"
    if proto not in selected["protocols"]:
        proto = selected["protocols"][0]
    hint = f" (подсказка: {selected.get('password_hint')})" if selected.get("password_hint") else ""
    password = args.password
    if not password and selected.get("requires_password"):
        password = getpass.getpass(f"Мастер-пароль сети «{selected['name']}»{hint}: ")
    token = args.token
    result = core.enroll(selected["slug"], proto, token=token, email="", master_password=password)
    print(f"\nГотово: устройство зарегистрировано в сети «{selected['name']}»")
    print(f"  IP-адрес: {result['vpn_ip']}")
    print(f"  Протокол: {result['active_protocol']}")
    print(f"  Профили:  {', '.join(result['configs'].keys())}")
    print(f"  Каталог:  {data_dir()}")
    return 0


def cmd_doctor(core: ClientCore, args) -> int:
    """Быстрая диагностика: что мешает подключению именно на этой машине."""
    from .tunnel import dry_run, is_admin, platform_banner, wireguard_exe

    checks: list[tuple[str, bool, str]] = []
    checks.append(("Права администратора", is_admin(),
                   "перезапустите от имени администратора" if not is_admin() else ""))
    wg = wireguard_exe()
    checks.append(("WireGuard установлен", bool(wg), wg or WIREGUARD_HINT))
    try:
        health = core.api.health()
        checks.append(("Сервер доступен", health.get("status") == "ok", core.state.server))
    except ApiError as exc:
        checks.append(("Сервер доступен", False, str(exc)))
    checks.append(("Устройство зарегистрировано", core.state.enrolled,
                   f"{core.state.network_name} · {core.state.vpn_ip}" if core.state.enrolled else
                   "выполните: cslvpn setup"))
    checks.append(("DRY-RUN отключён", not dry_run(),
                   "CSLVPN_DRY_RUN=1 — туннель не поднимается" if dry_run() else ""))

    if args.json:
        _print_json([{"check": n, "ok": ok, "detail": d} for n, ok, d in checks])
    else:
        print(f"{APP_NAME} · {platform_banner()}\n")
        for name, ok, detail in checks:
            mark = "✔" if ok else "✖"
            print(f" {mark} {name:<26} {detail}")
        print()
        if core.state.enrolled:
            for problem in core.preflight():
                print(f" ! {problem}")
    return 0 if all(ok for _, ok, _ in checks) else 1


def cmd_l2tp(core: ClientCore, args) -> int:
    """Параметры нативного L2TP/IPsec: сервер / логин / пароль / PSK.

    Нужны, когда клиент не хочется ставить: набрать эти 4 поля в Windows/Android
    можно вручную. В файл пишем с правами 0600.
    """
    from .core import _softether_params, l2tp_config
    from .settings import data_dir

    if not core.state.enrolled:
        print("Устройство не зарегистрировано. Сначала: cslvpn setup", file=sys.stderr)
        return 1
    if not l2tp_config(core.state.configs)[1]:
        core.refresh_config()
    _, cfg = l2tp_config(core.state.configs)
    if not cfg:
        print("Сервер не выдал профиль L2TP/IPsec: включён ли протокол в панели?", file=sys.stderr)
        return 2
    p = _softether_params(cfg["config"])
    data = {
        "server": p.get("host", ""),
        "username": p.get("username", ""),
        "password": p.get("password", ""),
        "psk": p.get("presharedkey") or p.get("psk", ""),
    }
    if args.json:
        _print_json(data)
    else:
        print("L2TP/IPsec (Windows: Параметры → Сеть → VPN → L2TP/IPsec PSK)\n")
        print(f"  Сервер:        {data['server']}")
        print(f"  Пользователь:  {data['username']}")
        print(f"  Пароль:        {data['password']}")
        print(f"  IPsec PSK:     {data['psk']}")
        print("\nМаршрутизация: только подсеть сети (интернет через VPN не идёт).")
    out_dir = Path(args.out) if args.out else data_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "l2tp-ipsec.txt"
    target.write_text(
        "L2TP/IPsec PSK\n"
        f"Сервер: {data['server']}\nПользователь: {data['username']}\n"
        f"Пароль: {data['password']}\nPSK: {data['psk']}\n",
        encoding="utf-8",
    )
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    if not args.json:
        print(f"\nСохранено: {target}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    state = ClientState.load()
    if args.server:
        state.server = args.server
        state.save()
    core = ClientCore(state=state)

    try:
        if args.cmd == "networks":
            nets = core.load_networks()
            if args.json:
                _print_json(nets)
            else:
                for n in nets:
                    lock = "🔒" if n.get("requires_password") else "  "
                    print(f"{lock} {n['slug']:<20} {n['name']:<24} {n['cidr']:<16} "
                          f"устройств={n['members']} онлайн={n['online']} протоколов={len(n['protocols'])}")
            return 0

        if args.cmd == "setup":
            return cmd_setup(core, args)

        if args.cmd == "request-network":
            _print_json(core.request_network(args.name, args.cidr, args.description, args.email))
            return 0

        if args.cmd == "enroll":
            password = args.password
            if not password and not args.token:
                try:
                    password = getpass.getpass("Мастер-пароль сети: ")
                except (EOFError, OSError):
                    password = ""
            if args.windows and not args.device_os:
                args.device_os = "windows"
            if args.device_os:
                core.state.platform = "android" if args.device_os == "android" else "desktop"
            res = core.enroll(args.network, args.protocol, token=args.token, email=args.email,
                              master_password=password)
            if args.json:
                _print_json(res)
            else:
                print(f"Зарегистрировано: {res['network']['name']} · {res['vpn_ip']} · {res['active_protocol']}")
                print(f"Профили: {', '.join(res['configs'].keys())}")
                info = res.get("protocol_info", {})
                for name, meta in info.items():
                    port = f":{meta['port']}" if meta.get("port") else ""
                    print(f"  - {meta.get('label', name)} ({meta.get('transport','')}{port})")
            if args.android or core.state.platform == "android":
                written = core.export_android()
                print("Android-файлы:")
                for k, v in written.items():
                    print(f"  {k}: {v}")
            return 0

        if args.cmd == "doctor":
            return cmd_doctor(core, args)

        if args.cmd == "l2tp":
            return cmd_l2tp(core, args)

        if args.cmd == "android":
            written = core.export_android(args.out)
            if args.json:
                _print_json(written)
            else:
                print("Готово для Android:")
                for k, v in written.items():
                    print(f"  {k}: {v}")
                print("WireGuard: импортируйте .conf; L2TP/IPsec: параметры в l2tp-ipsec.txt")
            return 0

        if args.cmd == "status":
            if not core.state.enrolled:
                print("Устройство не зарегистрировано. Запустите: cslvpn setup")
                return 1
            me = core.api.me(core.state.agent_token)
            _print_json(me) if args.json else print(
                f"{me['hostname']} · {me['vpn_ip']} · {me['network']['name']} · "
                f"{me['status']} · {me['protocol']}"
            )
            return 0

        if args.cmd == "config":
            if not core.state.configs:
                core.refresh_config()
            for name, item in core.state.configs.items():
                print(f"# ===== {name} · {item.get('description', '')} =====")
                print(item["config"])
                print()
            return 0

        if args.cmd == "connect":
            if args.protocol and args.protocol != core.state.protocol:
                core.state.protocol = args.protocol
                core.state.save()
            st = core.connect()
            print(st.text)
            if not args.foreground:
                return 0 if st.state == "connected" else 1
            if st.state != "connected":
                return 1
            print("Heartbeat активен. Ctrl+C для выхода.")
            try:
                while True:
                    time.sleep(5)
            except KeyboardInterrupt:
                core.disconnect()
            return 0

        if args.cmd == "disconnect":
            core.disconnect()
            print("Отключено")
            return 0

    except ApiError as exc:
        print(f"Ошибка API: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        return 130

    build_parser().print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
