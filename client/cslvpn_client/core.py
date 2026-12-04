"""Ядро клиента: общая логика для GUI и CLI (без зависимостей от GUI)."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .api import ApiError, ServerApi
from .settings import ClientState, data_dir, device_id, hostname, platform_arch, platform_os
from .tunnel import WIREGUARD_WINDOWS_URL, dry_run, is_admin, make_tunnel, wireguard_exe


@dataclass
class ClientEvents:
    """Колбэки для GUI (все опциональны)."""

    on_networks: object = None
    on_status: object = None
    on_enrolled: object = None
    on_error: object = None
    on_stats: object = None


@dataclass
class Status:
    state: str = "idle"  # idle | connecting | connected | error
    text: str = "Не подключено"
    rx: int = 0
    tx: int = 0
    detail: str = ""
    meta: dict = field(default_factory=dict)


class ClientCore:
    def __init__(self, state: ClientState | None = None, events: ClientEvents | None = None,
                 heartbeat_interval: int = 30):
        self.state = state or ClientState.load()
        self.events = events or ClientEvents()
        self.api = ServerApi(self.state.server)
        self._tunnel = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.heartbeat_interval = heartbeat_interval

    # ------------------------------------------------------------------ #
    # Сеть и регистрация
    # ------------------------------------------------------------------ #
    def set_server(self, url: str) -> None:
        self.state.server = url.rstrip("/")
        self.api = ServerApi(self.state.server)

    def load_networks(self) -> list[dict]:
        try:
            nets = self.api.networks()
        except ApiError as exc:
            self._error(str(exc))
            raise
        if self.events.on_networks:
            self.events.on_networks(nets)
        return nets

    def request_network(self, name: str, cidr: str, description: str, email: str) -> dict:
        return self.api.request_network(name, cidr, description, email)

    def enroll(self, network_slug: str, protocol: str, token: str = "", email: str = "",
               master_password: str = "") -> dict:
        result = self.api.enroll(
            network_slug=network_slug,
            hostname=hostname(),
            device_os="android" if self.state.platform == "android" else platform_os(),
            device_arch=platform_arch(),
            device_id=device_id(),
            protocol=protocol,
            token=token,
            email=email,
            master_password=master_password,
            platform=self.state.platform,
        )
        self.state.member_id = result["member_id"]
        self.state.agent_token = result["agent_token"]
        self.state.network_slug = result["network"]["slug"]
        self.state.network_name = result["network"]["name"]
        self.state.vpn_ip = result["vpn_ip"]
        self.state.protocol = result.get("active_protocol", protocol)
        self.state.configs = result.get("configs", {})
        self.state.protocol_info = result.get("protocol_info", {})
        network = result.get("network") or {}
        if network.get("cidr"):
            self.state.protocol_info.setdefault("network_cidr", network["cidr"])
            self.state.network_cidr = network["cidr"]
        if result.get("android"):
            self.state.platform = "android"
        self.state.email = email
        self.state.save()
        if self.events.on_enrolled:
            self.events.on_enrolled(result)
        self.loaded_member(result)
        return result

    def android_provisioning(self) -> dict:
        if not self.state.enrolled:
            raise ApiError("Устройство не зарегистрировано")
        return self.api.android_provisioning(self.state.agent_token)

    def export_android(self, target_dir: str | None = None) -> dict:
        """Выгружает .conf WireGuard и текстовые параметры для Android."""
        import json as _json

        data = self.android_provisioning()
        out_dir = Path(target_dir or (data_dir() / "android"))
        out_dir.mkdir(parents=True, exist_ok=True)
        written: dict[str, str] = {}
        wg = data.get("protocols", {}).get("wireguard")
        if wg:
            path = out_dir / (wg.get("filename") or "cslvpn.conf")
            path.write_text(wg["config"], encoding="utf-8")
            written["wireguard"] = str(path)
        # L2TP/IPsec: нативный стек сервера (l2tp-ipsec) или SoftEther (softether-l2tp) —
        # для системного VPN Android это один и тот же тип подключения «L2TP/IPsec PSK».
        protos = data.get("protocols", {})
        l2tp = protos.get("l2tp-ipsec") or protos.get("softether-l2tp")
        if l2tp:
            path = out_dir / "l2tp-ipsec.txt"
            path.write_text(
                "Android → Настройки → Сеть и интернет → VPN → L2TP/IPsec PSK\n"
                f"Сервер: {l2tp['host']}\nПользователь: {l2tp['username']}\n"
                f"Пароль: {l2tp['password']}\nIPsec PSK: {l2tp['psk']}\n",
                encoding="utf-8",
            )
            written["l2tp-ipsec"] = str(path)
        path = out_dir / "provisioning.json"
        path.write_text(_json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        written["json"] = str(path)
        return written

    def refresh_config(self, protocol: str | None = None) -> dict:
        if not self.state.enrolled:
            raise ApiError("Устройство не зарегистрировано")
        bundle = self.api.config(self.state.agent_token, self.state.member_id, protocol)
        self.state.configs = bundle.get("configs", {})
        if protocol:
            self.state.protocol = protocol
        self.state.save()
        return bundle

    # ------------------------------------------------------------------ #
    # Подключение
    # ------------------------------------------------------------------ #
    def loaded_member(self, result: dict) -> None:
        """Подготовка туннеля после регистрации/обновления профиля."""
        self._prepare_tunnel(result.get("configs", {}), protocol=result.get("active_protocol", self.state.protocol))

    def _prepare_tunnel(self, configs: dict, protocol: str) -> None:
        proto = protocol or self.state.protocol
        cfg = configs.get(proto)
        if not cfg:
            return
        tunnel = make_tunnel(proto)
        self._tunnel = tunnel
        self._last_config = cfg
        params = _softether_params(cfg["config"])
        if proto == "wireguard":
            tunnel.write_config(cfg["config"])
        elif proto == "l2tp-ipsec":
            # Нативный L2TP/IPsec: адрес сервера, логин/пароль и PSK отдаёт сервер.
            if params.get("psk") or params.get("presharedkey"):
                tunnel.configure(
                    host=params.get("host", ""),
                    username=params.get("username", ""),
                    password=params.get("password", ""),
                    psk=params.get("presharedkey") or params.get("psk", ""),
                    routes=self.routes_for_network(),
                )
        elif proto == "softether-l2tp":
            if params.get("psk"):
                tunnel.configure(host=params["host"], username=params["username"],
                                 password=params["password"], psk=params["psk"])
        else:
            if params.get("host"):
                tunnel.configure(host=params["host"], port=params.get("port", 443),
                                 hub=params.get("hub", "VPN"), username=params["username"],
                                 password=params["password"])

    def routes_for_network(self) -> tuple[str, ...]:
        """Маршруты, которые нужны туннелю: только подсеть сети + дополнительные
        из профиля. Интернет-шлюз (0.0.0.0/0) намеренно НЕ добавляется."""
        routes: list[str] = []
        cidr = self.state.network_cidr or self._cidr_from_protocol_info()
        if cidr:
            routes.append(cidr)
        for item in (self.state.extra_routes or "").split(","):
            item = item.strip()
            if item and item not in routes:
                routes.append(item)
        if not routes:
            routes.append("10.255.0.0/16")
        # страховка: маршрут по умолчанию через VPN не нужен ни при каких условиях
        return tuple(r for r in dict.fromkeys(routes) if r != "0.0.0.0/0")

    def _cidr_from_protocol_info(self) -> str:
        for value in self.state.protocol_info.values():
            if isinstance(value, dict) and value.get("network_cidr"):
                return value["network_cidr"]
        return ""

    # ------------------------------------------------------------------ #
    # Предварительные условия (что показать пользователю до подключения)
    # ------------------------------------------------------------------ #
    def preflight(self) -> list[str]:
        """Список проблем, мешающих подключению (пусто — всё в порядке).

        Проверки дешёвые и не меняют систему: права администратора, наличие
        клиента WireGuard для выбранного протокола.
        """
        problems: list[str] = []
        proto = self.state.protocol
        if not dry_run() and not is_admin():
            problems.append(
                "Нужны права администратора: закройте клиент и запустите его "
                "«от имени администратора» (туннель создаётся системной службой)."
            )
        if not dry_run() and proto == "wireguard" and not wireguard_exe():
            problems.append(
                f"Не установлен WireGuard for Windows — скачайте {WIREGUARD_WINDOWS_URL} "
                "(wireguard-amd64.msi). Остальные протоколы работают без него."
            )
        return problems

    def connect(self) -> Status:
        if not self.state.enrolled:
            st = Status("error", "Сначала выберите сеть и зарегистрируйте устройство")
            self._status(st)
            return st
        problems = self.preflight()
        if problems:
            st = Status("error", problems[0], detail="\n".join(problems))
            self._status(st)
            return st
        self._status(Status("connecting", "Подключение…"))
        try:
            bundle = self.refresh_config(self.state.protocol)
        except ApiError as exc:
            st = Status("error", f"Сервер отклонил подключение: {exc}")
            self._status(st)
            return st
        self._prepare_tunnel(bundle.get("configs", {}), self.state.protocol)
        if not self._tunnel:
            st = Status("error", f"Сервер не выдал конфигурацию для {self.state.protocol}")
            self._status(st)
            return st
        cfg = bundle["configs"][self.state.protocol]
        if self.state.protocol == "wireguard":
            res = self._tunnel.up(cfg["config"])
        else:
            res = self._tunnel.up()
        if not res.ok:
            st = Status("error", f"Не удалось подключиться: {res.message}",
                        detail=res.detail)
            self._status(st)
            return st
        st = Status("connected", f"Подключено · {self.state.network_name} · {self.state.vpn_ip}")
        self._status(st)
        self._start_heartbeat()
        return st

    def disconnect(self) -> Status:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
        if self._tunnel:
            self._tunnel.down()
        st = Status("idle", "Не подключено")
        self._status(st)
        return st

    # ------------------------------------------------------------------ #
    # Heartbeat и статистика
    # ------------------------------------------------------------------ #
    def send_heartbeat(self) -> None:
        if not self.state.enrolled:
            return
        stats = self._tunnel.stats() if self._tunnel else {}
        try:
            self.api.heartbeat(
                self.state.agent_token,
                self.state.member_id or 0,
                stats.get("rx", 0),
                stats.get("tx", 0),
                endpoint=stats.get("endpoint", ""),
                protocol=self.state.protocol,
            )
        except ApiError as exc:
            if exc.status in {401, 403}:
                self._error(f"Доступ закрыт сервером: {exc}")
        if self.events.on_stats:
            self.events.on_stats(stats)

    def _start_heartbeat(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def loop():
            while not self._stop.is_set():
                self.send_heartbeat()
                self._stop.wait(self.heartbeat_interval)

        self._thread = threading.Thread(target=loop, name="cslvpn-heartbeat", daemon=True)
        self._thread.start()

    # ------------------------------------------------------------------ #
    def _status(self, st: Status) -> None:
        if self.events.on_status:
            self.events.on_status(st)

    def _error(self, message: str) -> None:
        self.state.last_error = message
        if self.events.on_error:
            self.events.on_error(message)


L2TP_KEYS = ("l2tp-ipsec", "softether-l2tp")


def l2tp_config(configs: dict) -> tuple[str, dict | None]:
    """Первый доступный профиль L2TP/IPsec: (ключ протокола, профиль или None).

    Сервер отдаёт L2TP либо как «l2tp-ipsec» (xl2tpd + strongSwan), либо как
    «softether-l2tp» (встроенная функция SoftEther) — в зависимости от стека.
    """
    for key in L2TP_KEYS:
        cfg = (configs or {}).get(key)
        if cfg:
            return key, cfg
    return L2TP_KEYS[0], None


def _softether_params(config_text: str) -> dict:
    """Парсит профиль SoftEther в формате key=value (или «remote host port»)."""
    params: dict = {}
    for line in config_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            params[key.strip().lower()] = value.strip()
        elif line.startswith("remote "):
            parts = line.split()
            if len(parts) >= 2:
                params["host"] = parts[1]
                if len(parts) >= 3:
                    try:
                        params["port"] = int(parts[2])
                    except ValueError:
                        pass
    host = params.get("server") or params.get("hostname") or params.get("host", "")
    if ":" in host:
        h, _, p = host.partition(":")
        host = h
        try:
            params["port"] = int(p)
        except ValueError:
            pass
    params["host"] = host
    # профиль нативного L2TP: PreSharedKey=..., профиль SoftEther-L2TP: PSK=...
    if "presharedkey" in params and "psk" not in params:
        params["psk"] = params["presharedkey"]
    if "port" in params:
        try:
            params["port"] = int(params["port"])
        except (TypeError, ValueError):
            params.pop("port")
    return params
