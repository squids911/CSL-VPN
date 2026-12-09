"""CLI-клиент CSL-VPN (Linux/Windows, без GUI — для серверов и автоматизации).

Примеры:
  cslvpn networks                     список сетей на сервере
  cslvpn enroll --network ofis-minsk --protocol wireguard
  cslvpn connect --all                подключить все сети профиля
  cslvpn status                       состояние и статистика по каждой сети
  cslvpn peers --network ofis-minsk   участники сети
  cslvpn speedtest --network ofis-minsk [--peer 10.93.0.5]
  cslvpn disconnect --all             отключить всё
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
from .settings import APP_NAME, PROTOCOLS, ClientState, data_dir, is_windows
from .tunnel import WIREGUARD_WINDOWS_URL, platform_banner, protocol_label

WIREGUARD_HINT = f"скачайте {WIREGUARD_WINDOWS_URL} (wireguard-amd64.msi)"


def _print_json(data) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def _human(n: int | float) -> str:
    n = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} ТБ"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cslvpn", description=f"{APP_NAME} — клиент командной строки")
    p.add_argument("--server", help="адрес сервера, например https://v.csl.by")
    p.add_argument("--json", action="store_true", help="вывод в JSON")
    p.add_argument("--debug", action="store_true", help="подробный журнал в файл client.log")
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("networks", help="показать доступные сети")
    sub.add_parser("status", help="состояние устройства по каждой сети")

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
    c.add_argument("--network", default=None, help="slug сети (по умолчанию — первая в профиле)")
    c.add_argument("--protocol", default=None)
    c.add_argument("--all", action="store_true", help="подключить все сети профиля")
    c.add_argument("--foreground", action="store_true", help="держать процесс и слать heartbeat")

    d = sub.add_parser("disconnect", help="отключить туннель")
    d.add_argument("--network", default=None)
    d.add_argument("--all", action="store_true", help="отключить все сети")

    pr = sub.add_parser("peers", help="участники сети")
    pr.add_argument("--network", default=None)

    st = sub.add_parser("speedtest", help="тест скорости до сервера или участника сети")
    st.add_argument("--network", default=None)
    st.add_argument("--peer", default="", help="VPN-адрес участника (иначе — до сервера)")
    st.add_argument("--size", type=int, default=8, help="объём замера, МБ (по умолчанию 8)")

    cfg = sub.add_parser("config", help="показать конфигурации профилей")
    cfg.add_argument("--network", default=None)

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
    l.add_argument("--network", default=None)
    l.add_argument("--out", default=None, help="каталог для файла параметров")

    a = sub.add_parser("android", help="параметры подключения Android и QR (сохраняет файлы)")
    a.add_argument("--network", default=None)
    a.add_argument("--out", default=None, help="каталог для .conf и параметров")

    ex = sub.add_parser("exit", help="выход в интернет через узел сервера (exit node)")
    ex.add_argument("--network", default=None, help="slug сети (по умолчанию — первая в профиле)")
    ex.add_argument("--on", action="store_true", help="включить выход в интернет")
    ex.add_argument("--off", action="store_true", help="выключить выход в интернет")
    ex.add_argument("--node", default="", help="имя узла выхода (по умолчанию — первый доступный)")
    ex.add_argument("--list", action="store_true", help="показать узлы выхода и состояние")

    lg = sub.add_parser("logs", help="последние записи журнала клиента")
    lg.add_argument("-n", "--lines", type=int, default=50)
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
    from .tunnel import dry_run, is_admin, wireguard_exe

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
                   f"сетей в профиле: {len(core.state.networks)}" if core.state.enrolled else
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
        for slug, profile in core.state.networks.items():
            for problem in core.preflight(slug):
                print(f" ! [{profile.name}] {problem}")
    return 0 if all(ok for _, ok, _ in checks) else 1


def cmd_l2tp(core: ClientCore, args) -> int:
    """Параметры нативного L2TP/IPsec: сервер / логин / пароль / PSK.

    Нужны, когда клиент не хочется ставить: набрать эти 4 поля в Windows/Android
    можно вручную. В файл пишем с правами 0600.
    """
    data = core.l2tp_params(args.network)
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


def _print_speedtest(result) -> None:
    if result.error:
        print(f"Ошибка: {result.error}")
        return
    print(f"Цель: {result.target}")
    print(f"  Задержка:   {result.ping_ms} мс (джиттер {result.jitter_ms} мс)")
    print(f"  Приём:      {result.download_mbps} Мбит/с ({_human(result.bytes_down)})")
    print(f"  Отдача:     {result.upload_mbps} Мбит/с ({_human(result.bytes_up)})")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not is_windows():
        return _run_local(args)
    from .core_lease import CoreInUse, WindowsCoreLease
    from .service_presence import service_registered
    try:
        if service_registered():
            return _run_service(args)
        lease = WindowsCoreLease()
    except (CoreInUse, OSError, RuntimeError):
        print("Не удалось проверить единственного владельца ядра CSL-VPN.", file=sys.stderr)
        return 2
    try:
        return _run_local(args)
    finally:
        lease.close()


def _run_service(args) -> int:
    """Supported service commands never construct ClientCore or touch client.json."""
    if args.cmd not in {"status", "networks", "enroll", "connect", "disconnect"} or args.server or args.debug:
        print("Эта команда пока не поддерживается службой; локальное ядро не запускается.", file=sys.stderr)
        return 2
    if args.cmd == 'networks':
        return _service_networks(args)
    if args.cmd == 'enroll':
        return _service_enroll(args)
    if args.cmd in {'connect', 'disconnect'}:
        return _service_tunnel_command(args)
    from .service_pipe import query_application_snapshot, query_status
    try:
        status = query_status()
        if (status.get("service") != "running"
                or "app_snapshot" not in status.get("capabilities", [])):
            raise ValueError("application service unavailable")
        snapshot = query_application_snapshot()
        networks = snapshot.get("networks")
        if not isinstance(networks, list) or len(networks) > 8:
            raise ValueError("invalid snapshot")
        rows = []
        for item in networks:
            if not isinstance(item, dict):
                raise ValueError("invalid snapshot")
            row = {name: item.get(name, "") for name in ("slug", "name", "vpn_ip", "protocol")}
            if any(type(value) is not str or len(value) > 64 for value in row.values()):
                raise ValueError("invalid snapshot")
            tunnel = item.get('tunnel')
            states = {'idle': 'Не подключено', 'connecting': 'Подключение', 'connected': 'Туннель запущен',
                      'disconnecting': 'Отключение', 'cleanup': 'Ожидание очистки', 'retrying': 'Повтор подключения',
                      'blocked': 'Доступ запрещён сервером', 'error': 'Ошибка туннеля'}
            state = tunnel.get('state') if type(tunnel) is dict else None
            if type(state) is not str or state not in states:
                state = 'unknown'
            rows.append({"network": row["slug"], "name": row["name"], "vpn_ip": row["vpn_ip"],
                         "protocol": row["protocol"], "state": state,
                         "text": states.get(state, "Состояние VPN пока недоступно через службу")})
        if args.json:
            _print_json(rows)
        elif rows:
            for row in rows:
                print(f"{_safe_terminal(row['name'])} · {_safe_terminal(row['vpn_ip'])} · {row['text']}")
        else:
            print("В профиле нет сетей")
        if snapshot.get("truncated") is True:
            print("Показана только часть сетей.", file=sys.stderr)
        return 0 if rows else 1
    except (OSError, RuntimeError, ValueError, TypeError):
        print("Служба недоступна или отказала в доступе; локальное ядро не запускается.", file=sys.stderr)
        return 2


def _console_print(text: str, *, file=None) -> None:
    """Write safely to legacy Windows code pages without changing stream config."""
    stream = file if file is not None else sys.stdout
    encoding = getattr(stream, 'encoding', None)
    if encoding:
        text = text.encode(encoding, errors='backslashreplace').decode(encoding)
    print(text, file=stream)


def _service_tunnel_command(args) -> int:
    """Submit a typed service request; this does not imply a VPN handshake."""
    from .service_pipe import query_application_snapshot, query_status, set_service_tunnel_desired
    from .service_runtime import valid_network_id
    if args.cmd == 'connect' and (args.protocol is not None or args.foreground):
        print('Смените протокол отдельно; служба работает в фоне.', file=sys.stderr)
        return 2
    try:
        if 'set_tunnel_desired' not in query_status().get('capabilities', []):
            raise ValueError('tunnel control unavailable')
        snapshot = query_application_snapshot()
        networks = snapshot.get('networks')
        if type(networks) is not list or len(networks) > 8:
            raise ValueError('invalid snapshot')
        if args.all:
            if args.network is not None or snapshot.get('truncated') is not False:
                raise ValueError('incomplete network list')
            slugs = [item['slug'] for item in networks if type(item) is dict and item.get('enrolled') is True]
        elif args.network is not None:
            slugs = [args.network]
        else:
            slugs = [item['slug'] for item in networks if type(item) is dict and item.get('enrolled') is True][:1]
        if not slugs or any(not valid_network_id(slug) for slug in slugs) or len(slugs) != len(set(slugs)):
            raise ValueError('network unavailable')
        result = []
        for slug in slugs:
            tunnel = set_service_tunnel_desired(slug, args.cmd == 'connect')
            result.append({'network': slug, **tunnel})
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        # A previous command in --all may already have succeeded. Never claim
        # this batch is atomic; status must be queried to learn actual state.
        _console_print('Не все команды выполнены. Проверьте состояние службы и сетей; локальное ядро не запускается.', file=sys.stderr)
        return 2
    # A display/encoding failure must not be reported as a failed IPC command:
    # the service may already have acted on the request.
    if args.json:
        _console_print(json.dumps(result, ensure_ascii=True, indent=2))
    else:
        for item in result:
            _console_print(f"{item['network']}: команда принята ({item['state']}); handshake не проверен")
    return 0


def _safe_terminal(value: str) -> str:
    return ''.join(ch for ch in value if ord(ch) >= 32 and not 127 <= ord(ch) <= 159)


def _service_networks(args) -> int:
    from .service_pipe import query_status, start_service_discovery, service_discovery_status
    from .service_runtime import _public_networks
    try:
        capabilities = query_status().get('capabilities', [])
        if not all(item in capabilities for item in ('start_discovery', 'discovery_status')):
            raise ValueError('discovery unavailable')
        job_id = start_service_discovery()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            job = service_discovery_status(job_id)
            if job['state'] == 'error':
                raise RuntimeError('discovery failed')
            if job['state'] == 'complete':
                result = job.get('result')
                if type(result) is not dict:
                    raise ValueError('invalid discovery result')
                public = _public_networks(result.get('networks'))
                rows = public['networks']
                if args.json:
                    _print_json(rows)
                else:
                    for row in rows:
                        mark = '🔒' if row['requires_password'] else '  '
                        print(f"{mark} {row['slug']} · {_safe_terminal(row['name'])} · {row['cidr']}")
                if public['truncated'] or result.get('truncated') is True:
                    print('Показана только часть сетей.', file=sys.stderr)
                return 0
            time.sleep(.2)
        raise TimeoutError('discovery timed out')
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        print('Служба не смогла получить список сетей; локальное ядро не запускается.', file=sys.stderr)
        return 2


def _service_enroll(args) -> int:
    from .service_pipe import (query_status, query_application_snapshot, service_enrollment_recovery,
                               start_service_enrollment, service_enrollment_status)
    if args.android or (args.device_os and args.device_os != 'windows'):
        print('Регистрация Android пока не поддерживается службой.', file=sys.stderr)
        return 2
    try:
        caps = query_status().get('capabilities', [])
        if not all(name in caps for name in ('start_enrollment', 'enrollment_status', 'enrollment_recovery')):
            raise ValueError('enrollment unavailable')
        if service_enrollment_recovery()['state'] != 'clear':
            print('Предыдущая регистрация требует восстановления; повторный запрос заблокирован.', file=sys.stderr)
            return 2
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        print('Служба недоступна; локальное ядро не запускается.', file=sys.stderr)
        return 2
    password = args.password
    if not password and not args.token:
        try:
            password = getpass.getpass('Мастер-пароль сети: ')
        except (EOFError, OSError):
            password = ''
    try:
        job_id = start_service_enrollment(args.network, args.protocol, args.token, args.email, password)
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            job = service_enrollment_status(job_id)
            if job['state'] == 'complete':
                if job['result']['outcome'] != 'complete':
                    raise RuntimeError('unknown enrollment outcome')
                # The result is durable, even if the following display query fails.
                try:
                    snapshot = query_application_snapshot()
                    item = next(row for row in snapshot['networks'] if row['slug'] == args.network)
                    fields = {key: item.get(key, '') for key in ('name', 'vpn_ip', 'protocol')}
                    if any(type(v) is not str or len(v) > 64 for v in fields.values()):
                        raise ValueError('invalid snapshot')
                    result = {'network': args.network, **fields}
                except (OSError, RuntimeError, ValueError, KeyError, TypeError, StopIteration):
                    result = {'network': args.network}
                if args.json:
                    _print_json(result)
                else:
                    print('Устройство зарегистрировано службой:', _safe_terminal(result['network']))
                return 0
            if job['state'] == 'error':
                break
            time.sleep(.2)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        pass
    print('Результат регистрации неизвестен: устройство могло быть создано на сервере. '
          'Не повторяйте запрос; требуется восстановление.', file=sys.stderr)
    return 2


def _run_local(args) -> int:
    state = ClientState.load()
    if args.server:
        state.server = args.server
    core = ClientCore(state=state)
    if args.server:
        core.save()
    if args.debug:
        core.log.set_debug(True, data_dir() / "logs")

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
                written = core.export_android(slug=res["network"]["slug"])
                print("Android-файлы:")
                for k, v in written.items():
                    print(f"  {k}: {v}")
            return 0

        if args.cmd == "doctor":
            return cmd_doctor(core, args)

        if args.cmd == "l2tp":
            return cmd_l2tp(core, args)

        if args.cmd == "android":
            written = core.export_android(args.out, slug=args.network)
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
            rows = []
            for slug, profile in core.state.networks.items():
                session = core.sessions.get(slug)
                st = session.status if session else None
                stats = session.stats if session else {}
                rows.append({
                    "network": slug, "name": profile.name, "vpn_ip": profile.vpn_ip,
                    "protocol": profile.protocol, "state": st.state if st else "idle",
                    "text": st.text if st else "Не подключено",
                    "rx": stats.get("rx", 0), "tx": stats.get("tx", 0),
                    "members": len(session.peers) if session else 0,
                })
            if args.json:
                _print_json(rows)
            else:
                for r in rows:
                    mark = {"connected": "●", "connecting": "…", "error": "✖"}.get(r["state"], "○")
                    print(f" {mark} {r['name']:<22} {r['vpn_ip']:<14} "
                          f"{protocol_label(r['protocol']):<14} {r['state']:<10} "
                          f"↓{_human(r['rx'])} ↑{_human(r['tx'])}")
            return 0

        if args.cmd == "peers":
            profile = core._profile(args.network)  # noqa: SLF001 — выбор сети по умолчанию
            data = core.api.peers(profile.agent_token)
            if args.json:
                _print_json(data)
            else:
                print(f"Сеть «{data['network']['name']}» ({data['network']['cidr']}):")
                for p in data["peers"]:
                    mark = "●" if p["online"] else "○"
                    me = "  (это устройство)" if p["is_self"] else ""
                    print(f" {mark} {p['hostname']:<24} {p['vpn_ip']:<14} "
                          f"↓{_human(p['rx_bytes'])} ↑{_human(p['tx_bytes'])}{me}")
            return 0

        if args.cmd == "speedtest":
            size = max(1, min(64, args.size)) * 1024 * 1024
            if args.peer:
                from .speedtest import peer_test

                result = peer_test(args.peer, size=size, log=core.log)
            else:
                from .speedtest import server_test

                profile = core._profile(args.network)  # noqa: SLF001
                result = server_test(profile.speedtest_url, profile.agent_token, size=size,
                                     log=core.log)
            if args.json:
                _print_json(result.__dict__)
            else:
                _print_speedtest(result)
            return 0 if result.ok else 1

        if args.cmd == "config":
            profile = core._profile(args.network)  # noqa: SLF001
            if not profile.configs:
                core.refresh_config(profile.slug)
            for name, item in profile.configs.items():
                print(f"# ===== {name} · {item.get('description', '')} =====")
                print(item["config"])
                print()
            return 0

        if args.cmd == "connect":
            if args.all:
                result = core.connect_all(auto_only=False)
                if not result:
                    print("В профиле нет зарегистрированных сетей")
                    return 1
                ok = True
                for slug, st in result.items():
                    print(f"[{slug}] {st.text}")
                    ok = ok and st.state == "connected"
                if not args.foreground:
                    return 0 if ok else 1
            else:
                slug = args.network or core.default_slug
                profile = core.state.networks.get(slug)
                if profile is None:
                    print(f"Сеть {slug or '(не выбрана)'} не найдена в профиле", file=sys.stderr)
                    return 1
                if args.protocol and args.protocol != profile.protocol:
                    if args.protocol not in dict(PROTOCOLS):
                        print(f"Неизвестный протокол: {args.protocol}", file=sys.stderr)
                        return 2
                    profile.protocol = args.protocol
                    core.save()
                st = core.connect(slug)
                print(st.text)
                if not args.foreground:
                    return 0 if st.state == "connected" else 1
            print("Heartbeat активен. Ctrl+C для выхода.")
            try:
                while True:
                    time.sleep(5)
            except KeyboardInterrupt:
                core.shutdown()
            return 0

        if args.cmd == "disconnect":
            if args.all:
                core.disconnect_all()
                print("Отключено: все сети")
            else:
                core.disconnect(args.network)
                print("Отключено")
            return 0

        if args.cmd == "exit":
            slug = args.network or core.default_slug
            if slug not in core.state.networks:
                print(f"Сеть {slug or '(не выбрана)'} не найдена в профиле", file=sys.stderr)
                return 1
            if args.list:
                rows = [{"network": slug, "enabled": core.exit_enabled(slug),
                         "node": core.state.networks[slug].exit_node}]
                rows[0]["nodes"] = core.exit_nodes(slug)
                if args.json:
                    _print_json(rows[0])
                else:
                    state = "включён" if rows[0]["enabled"] else "выключен"
                    print(f"Выход в интернет: {state}"
                          + (f" через {rows[0]['node']}" if rows[0]["node"] else ""))
                    nodes = rows[0]["nodes"]
                    if not nodes:
                        print("Сервер не предлагает узлы выхода")
                    for n in nodes:
                        print(f"  · {n.get('name')} — {n.get('host')}:{n.get('port')}"
                              f" {n.get('description', '')}".rstrip())
                return 0
            if not (args.on or args.off):
                print("Укажите --on, --off или --list", file=sys.stderr)
                return 2
            st = core.set_exit_internet(args.on, slug, args.node)
            print(st.text)
            return 0 if st.state != "error" else 1

        if args.cmd == "logs":
            records = core.log.records()[-max(1, args.lines):]
            for r in records:
                print(r.formatted())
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
