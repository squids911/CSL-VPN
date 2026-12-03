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
import json
import sys
import time

from .api import ApiError
from .core import ClientCore
from .settings import APP_NAME, ClientState, data_dir
from .tunnel import platform_banner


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
    e.add_argument("--token", default="", help="код приглашения")
    e.add_argument("--email", default="")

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
    s.add_argument("--token", default="")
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
        print(f"  {i}. {n['name']:<22} {n['cidr']:<16} устройств: {n['members']:<4} "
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
    token = args.token or input("Код приглашения (Enter — если не нужен): ").strip()
    result = core.enroll(selected["slug"], proto, token=token, email="")
    print(f"\nГотово: устройство зарегистрировано в сети «{selected['name']}»")
    print(f"  IP-адрес: {result['vpn_ip']}")
    print(f"  Протокол: {result['active_protocol']}")
    print(f"  Профили:  {', '.join(result['configs'].keys())}")
    print(f"  Каталог:  {data_dir()}")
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
                    print(f"{n['slug']:<20} {n['name']:<24} {n['cidr']:<16} "
                          f"устройств={n['members']} онлайн={n['online']}")
            return 0

        if args.cmd == "setup":
            return cmd_setup(core, args)

        if args.cmd == "request-network":
            _print_json(core.request_network(args.name, args.cidr, args.description, args.email))
            return 0

        if args.cmd == "enroll":
            res = core.enroll(args.network, args.protocol, token=args.token, email=args.email)
            if args.json:
                _print_json(res)
            else:
                print(f"Зарегистрировано: {res['network']['name']} · {res['vpn_ip']} · {res['active_protocol']}")
                print(f"Профили: {', '.join(res['configs'].keys())}")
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
