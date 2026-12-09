"""Ядро клиента: общая логика для GUI и CLI (без зависимостей от GUI).

Устройство может быть подключено к нескольким сетям одновременно. Каждая сеть
— это `NetworkProfile` в `ClientState` и `NetworkSession` в ядре: свой туннель,
свой heartbeat, свой список участников и свой слушатель теста скорости.
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from .api import ApiError, ServerApi
from .logs import ClientLog
from .office import office_wireguard_config
from .settings import (ClientState, NetworkProfile, data_dir, device_id, hostname, platform_arch,
                       platform_os)
from .speedtest import PeerListener, peer_test, probe, server_test
from .tunnel import (WIREGUARD_WINDOWS_URL, adapter_ip, dry_run, is_admin, make_tunnel,
                     set_tunnel_logger, wireguard_exe)

if TYPE_CHECKING:
    from .updater import UpdateInfo

RECONNECT_DELAYS = (5, 10, 20, 40, 60)
MAX_RECONNECT_ATTEMPTS = len(RECONNECT_DELAYS)


def _host_of(url: str) -> str:
    """Имя хоста из адреса панели (для подписи «интернет через …»)."""
    text = (url or "").strip()
    for prefix in ("https://", "http://"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    return text.split("/")[0]


class ClientEvents:
    """Колбэки для GUI (все опциональны)."""

    on_networks: object = None      # (networks)
    on_status: object = None        # (slug, Status)
    on_enrolled: object = None      # (result)
    on_error: object = None         # (message)
    on_stats: object = None         # (slug, stats)
    on_peers: object = None         # (slug, peers_data)
    on_listener: object = None      # (slug, running, message)
    on_log_sent: object = None      # (ok, message) — журнал ушёл на сервер


@dataclass
class Status:
    state: str = "idle"  # idle | connecting | connected | error
    text: str = "Не подключено"
    rx: int = 0
    tx: int = 0
    detail: str = ""
    meta: dict = field(default_factory=dict)


class NetworkSession:
    """Состояние одного подключения (сети)."""

    def __init__(self, slug: str, profile: NetworkProfile):
        self.slug = slug
        self.profile = profile
        self.tunnel = None
        self.status = Status()
        self.busy = False
        self.connected_at = 0.0
        self.stats: dict = {}
        self.peers: list[dict] = []
        self.peers_error = ""
        self.reconnect_attempts = 0
        self.next_retry_at = 0.0
        self.listener: PeerListener | None = None
        # Второй туннель — «выход в интернет через узел» (маршрут 0.0.0.0/0)
        self.exit_tunnel = None
        self.exit_status = Status()
        self.lock = threading.RLock()

    @property
    def connected(self) -> bool:
        return self.status.state == "connected"

    @property
    def protocol(self) -> str:
        return self.profile.protocol


class ClientCore:
    def __init__(self, state: ClientState | None = None, events: ClientEvents | None = None,
                 heartbeat_interval: int = 30, log: ClientLog | None = None,
                 state_store=None, api_factory=None):
        if state is not None and state_store is not None:
            raise ValueError("state and state_store are mutually exclusive")
        self._state_store = state_store
        self.state = state_store.read() if state_store is not None else (state or ClientState.load())
        self.events = events or ClientEvents()
        self.log = log or ClientLog()
        self._log_sent_at: dict[str, float] = {}
        self._api_factory = api_factory or ServerApi
        self.api = self._api_factory(self.state.server, log=self.log)
        self.heartbeat_interval = heartbeat_interval
        self.sessions: dict[str, NetworkSession] = {}
        for slug, profile in self.state.networks.items():
            self.sessions[slug] = NetworkSession(slug, profile)
        self._stop = threading.Event()
        self._monitor: threading.Thread | None = None
        self._monitor_lock = threading.Lock()
        self._save_lock = threading.Lock()
        set_tunnel_logger(self.log)
        self._register_secrets()

    # ------------------------------------------------------------------ #
    # Служебное
    # ------------------------------------------------------------------ #
    def save(self) -> None:
        """Serialize profile writes made through this core instance.

        This is not cross-process locking: a service-backed GUI must not write
        the local profile directly or run another ClientCore.
        """
        with self._save_lock:
            if self._state_store is None:
                self.state.save()
            else:
                self._state_store.replace(self.state)

    def _register_secrets(self) -> None:
        """Секреты профилей не должны попадать в журнал."""
        for profile in self.state.networks.values():
            self.log.add_secret(profile.agent_token)
            for item in profile.configs.values():
                text = (item or {}).get("config", "")
                for key in ("PrivateKey", "Password", "PreSharedKey", "PSK", "PresharedKey"):
                    for match in re.finditer(rf"{key}\s*[=:]\s*(\S+)", text, re.IGNORECASE):
                        self.log.add_secret(match.group(1).strip('"'))

    def _session(self, slug: str) -> NetworkSession | None:
        session = self.sessions.get(slug)
        if session is None:
            profile = self.state.networks.get(slug)
            if profile is None:
                return None
            session = self.sessions[slug] = NetworkSession(slug, profile)
        return session

    @property
    def default_slug(self) -> str:
        for slug, profile in self.state.networks.items():
            if profile.enrolled:
                return slug
        return next(iter(self.state.networks), "")

    def _profile(self, slug: str | None = None) -> NetworkProfile:
        slug = slug or self.default_slug
        profile = self.state.networks.get(slug)
        if profile is None or not profile.enrolled:
            raise ApiError("Устройство не зарегистрировано в этой сети")
        return profile

    def _status(self, slug: str, st: Status) -> None:
        session = self._session(slug)
        if session is not None:
            session.status = st
        self.log.info("core", f"[{slug}] {st.state}: {st.text}"
                      + (f" | {st.detail[:200]}" if st.detail else ""))
        if self.events.on_status:
            self.events.on_status(slug, st)

    def _error(self, message: str) -> None:
        self.state.last_error = message
        self.log.error("core", message)
        if self.events.on_error:
            self.events.on_error(message)

    # ------------------------------------------------------------------ #
    # Сеть и регистрация
    # ------------------------------------------------------------------ #
    def set_server(self, url: str) -> None:
        self.state.server = url.rstrip("/")
        self.api = self._api_factory(self.state.server, log=self.log)
        self.save()

    def load_networks(self) -> list[dict]:
        try:
            nets = self.api.networks()
        except ApiError as exc:
            self._error(str(exc))
            raise
        self.log.info("core", f"получено сетей: {len(nets)}")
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
        network = result.get("network") or {}
        slug = network.get("slug") or network_slug
        profile = self.state.networks.get(slug) or NetworkProfile(slug=slug)
        profile.name = network.get("name") or profile.name or slug
        profile.member_id = result["member_id"]
        profile.agent_token = result["agent_token"]
        profile.vpn_ip = result["vpn_ip"]
        profile.protocol = result.get("active_protocol", protocol)
        profile.configs = result.get("configs", {})
        profile.protocol_info = result.get("protocol_info", {})
        profile.network_cidr = network.get("cidr") or profile.network_cidr
        profile.speedtest_url = result.get("speedtest_url", profile.speedtest_url)
        profile.last_error = ""
        self.state.networks[slug] = profile
        session = self.sessions.get(slug)
        if session is None:
            session = self.sessions[slug] = NetworkSession(slug, profile)
        else:
            session.profile = profile
        self.state.email = email or self.state.email
        if result.get("android"):
            self.state.platform = "android"
        self._register_secrets()
        self.save()
        self.log.info("core", f"устройство зарегистрировано: сеть «{profile.name}», "
                              f"адрес {profile.vpn_ip}, протокол {profile.protocol}")
        if self.events.on_enrolled:
            self.events.on_enrolled(result)
        return result

    def refresh_config(self, slug: str | None = None, protocol: str | None = None) -> dict:
        profile = self._profile(slug)
        bundle = self.api.config(profile.agent_token, profile.member_id or 0, protocol)
        profile.configs = bundle.get("configs", {})
        if protocol:
            profile.protocol = protocol
        if bundle.get("speedtest_url"):
            profile.speedtest_url = bundle["speedtest_url"]
        self._register_secrets()
        self.save()
        return bundle

    # ------------------------------------------------------------------ #
    # Выход в интернет через узел (правый клик в окне клиента)
    # ------------------------------------------------------------------ #
    def exit_nodes(self, slug: str | None = None) -> list[dict]:
        """Каталог узлов выхода, доступных этому устройству."""
        profile = self._profile(slug)
        try:
            return self.api.exit_nodes(profile.agent_token)
        except (ApiError, AttributeError) as exc:
            self.log.warn("core", f"каталог узлов выхода недоступен: {exc}")
            return []

    def exit_enabled(self, slug: str | None = None) -> bool:
        session = self._session(slug or self.default_slug)
        return bool(session and session.profile.exit_internet)

    def set_exit_internet(self, enabled: bool, slug: str | None = None,
                          node: str = "") -> Status:
        """Включить/выключить весь трафик через узел сервера.

        Включение поднимает ВТОРОЙ WireGuard-туннель с тем же ключом и адресом,
        но с AllowedIPs = 0.0.0.0/0. Основной сетевой туннель остаётся — так
        связанность внутри сети не теряется, а маршрут по умолчанию уходит
        в туннель выхода.
        """
        slug = slug or self.default_slug
        session = self._session(slug)
        if session is None:
            return Status("error", "Сеть не найдена")
        profile = session.profile
        if enabled and not session.connected:
            return Status("error", "Сначала подключитесь к сети")
        with session.lock:
            if enabled:
                cfg = (profile.configs or {}).get("wireguard-exit")
                if not cfg:
                    try:
                        bundle = self.refresh_config(slug, profile.protocol)
                        cfg = (bundle.get("configs") or {}).get("wireguard-exit")
                    except ApiError as exc:
                        return Status("error", f"Сервер не выдал профиль выхода: {exc}")
                if not cfg:
                    return Status("error", "Сервер не поддерживает выход в интернет для этой сети")
                tunnel = make_tunnel("wireguard-exit", slug)
                res = tunnel.up(cfg["config"])
                if not res.ok:
                    return Status("error", f"Не удалось включить выход в интернет: {res.message}",
                                  detail=res.detail)
                deadline = time.monotonic() + 6.0
                while time.monotonic() < deadline and not tunnel.alive():
                    time.sleep(0.5)
                if not tunnel.alive():
                    tunnel.down()
                    return Status("error", "Туннель выхода не появился: интерфейс не поднялся")
                session.exit_tunnel = tunnel
                profile.exit_internet = True
                profile.exit_node = node or profile.exit_node or _host_of(self.state.server)
                st = Status("connected", f"Интернет через {profile.exit_node}")
            else:
                if session.exit_tunnel is not None:
                    session.exit_tunnel.down()
                    session.exit_tunnel = None
                profile.exit_internet = False
                st = Status("connected", "Выход в интернет выключен")
            session.exit_status = st
            self.save()
            self.log.info("core", f"[{slug}] выход в интернет: "
                                  f"{'включён' if enabled else 'выключен'}")
            if self.events.on_status:
                self.events.on_status(slug, st)
            return st

    def toggle_exit_internet(self, slug: str | None = None) -> Status:
        slug = slug or self.default_slug
        return self.set_exit_internet(not self.exit_enabled(slug), slug)

    def remove_network(self, slug: str) -> None:
        """Отключиться и забыть сеть (профиль и токен удаляются с диска)."""
        self.disconnect(slug)
        self.state.networks.pop(slug, None)
        self.sessions.pop(slug, None)
        self.save()
        self.log.info("core", f"сеть {slug} удалена из профилей")

    def android_provisioning(self, slug: str | None = None) -> dict:
        profile = self._profile(slug)
        return self.api.android_provisioning(profile.agent_token)

    def export_android(self, target_dir: str | None = None, slug: str | None = None) -> dict:
        """Выгружает .conf WireGuard и текстовые параметры для Android."""
        import json as _json

        data = self.android_provisioning(slug)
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

    def l2tp_params(self, slug: str | None = None) -> dict:
        """Параметры L2TP/IPsec для системного VPN: сервер/логин/пароль/PSK."""
        profile = self._profile(slug)
        key, cfg = l2tp_config(profile.configs)
        if not cfg:
            bundle = self.refresh_config(slug)
            key, cfg = l2tp_config(bundle.get("configs", {}))
        if not cfg:
            raise ApiError("Сервер не выдал профиль L2TP/IPsec: включён ли протокол в панели?")
        params = _softether_params(cfg["config"])
        return {
            "protocol": key,
            "server": params.get("host", ""),
            "username": params.get("username", ""),
            "password": params.get("password", ""),
            "psk": params.get("presharedkey") or params.get("psk", ""),
            "cidr": profile.network_cidr or "10.255.0.0/16",
        }

    # ------------------------------------------------------------------ #
    # Подключение
    # ------------------------------------------------------------------ #
    def routes_for_network(self, slug: str | None = None) -> tuple[str, ...]:
        """Маршруты, которые нужны туннелю: только подсеть сети + дополнительные
        из профиля. Интернет-шлюз (0.0.0.0/0) намеренно НЕ добавляется."""
        profile = self.state.networks.get(slug or self.default_slug)
        routes: list[str] = []
        cidr = (profile.network_cidr if profile else "") or self._cidr_from_protocol_info(profile)
        if cidr:
            routes.append(cidr)
        for item in ((profile.extra_routes if profile else "") or "").split(","):
            item = item.strip()
            if item and item not in routes:
                routes.append(item)
        if not routes:
            routes.append("10.255.0.0/16")
        # страховка: маршрут по умолчанию через VPN не нужен ни при каких условиях
        return tuple(r for r in dict.fromkeys(routes) if r != "0.0.0.0/0")

    @staticmethod
    def _cidr_from_protocol_info(profile: NetworkProfile | None) -> str:
        if profile is None:
            return ""
        for value in profile.protocol_info.values():
            if isinstance(value, dict) and value.get("network_cidr"):
                return value["network_cidr"]
        return ""

    def preflight(self, slug: str | None = None) -> list[str]:
        """Список проблем, мешающих подключению (пусто — всё в порядке).

        Проверки дешёвые и не меняют систему: права администратора, наличие
        клиента WireGuard для выбранного протокола.
        """
        problems: list[str] = []
        profile = self.state.networks.get(slug or self.default_slug)
        proto = profile.protocol if profile else "wireguard"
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

    def _prepare_tunnel(self, slug: str, configs: dict, protocol: str):
        """Создаёт и настраивает туннель. Возвращает (tunnel, ошибка|None)."""
        profile = self._profile(slug)
        cfg = (configs or {}).get(protocol)
        if not cfg:
            return None, f"Сервер не выдал конфигурацию для {protocol}"
        tunnel = make_tunnel(protocol, slug)
        params = _softether_params(cfg["config"])
        if profile.office_mode and protocol != "wireguard":
            return None, "Режим офиса пока доступен только для WireGuard"
        if protocol == "wireguard":
            tunnel.write_config(cfg["config"])
            return tunnel, None
        if protocol in {"l2tp-ipsec", "softether-l2tp"}:
            psk = params.get("presharedkey") or params.get("psk")
            if not psk:
                return None, "В профиле L2TP/IPsec нет предварительного ключа (PSK)"
            res = tunnel.configure(host=params.get("host", ""), username=params.get("username", ""),
                                   password=params.get("password", ""), psk=psk,
                                   routes=self.routes_for_network(slug))
        else:
            if not params.get("host"):
                return None, "В профиле SoftEther нет адреса сервера"
            res = tunnel.configure(host=params["host"], port=params.get("port", 443),
                                   hub=params.get("hub", "VPN"), username=params.get("username", ""),
                                   password=params.get("password", ""))
        if not res.ok:
            return None, f"Не удалось настроить подключение: {res.message}"
        del profile
        return tunnel, None

    # ------------------------------------------------------------------ #
    # Диагностика: отправка журнала на сервер
    # ------------------------------------------------------------------ #
    def upload_logs(self, reason: str = "manual") -> dict:
        """Отправляет журнал на сервер (панель → устройство → «Журналы устройства»).

        Уходит текст буфера с учётом min_level; секреты уже вырезаны журналом.
        Токен берём от первой зарегистрированной сети.
        """
        profile = next((p for p in self.state.networks.values() if p.enrolled), None)
        if profile is None:
            raise ApiError("Устройство не зарегистрировано: журнал привязать некуда")
        text = self.log.as_text()
        if not text.strip():
            raise ApiError("Журнал пуст — сначала включите debug mode и повторите действие")
        result = self.api.upload_log(profile.agent_token, text, reason=reason)
        self.log.info("core", f"журнал отправлен на сервер ({len(text)} символов, {reason})")
        return result

    def _auto_upload_log(self, slug: str) -> None:
        """Автоотправка журнала при ошибке подключения (если включён debug mode).

        Не чаще раза в 10 минут на сеть и только в фоне: ошибка подключения не
        должна подвисать из-за сетевого запроса.
        """
        if not self.state.debug_mode:
            return
        now = time.monotonic()
        last = self._log_sent_at.get(slug)
        if last is not None and now - last < 600:
            return
        self._log_sent_at[slug] = now

        def worker() -> None:
            try:
                self.upload_logs(reason="error")
                ok, message = True, "Журнал отправлен на сервер (автоматически)"
            except Exception as exc:  # noqa: BLE001 — диагностика не должна мешать
                ok, message = False, f"Не удалось отправить журнал: {exc}"
            callback = self.events.on_log_sent
            if callback:
                try:
                    callback(ok, message)
                except Exception:  # noqa: BLE001
                    pass

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------ #
    # Обновление клиента
    # ------------------------------------------------------------------ #
    def check_update(self) -> "UpdateInfo":
        """Проверяет на сервере наличие новой версии клиента."""
        from .updater import check

        return check(self.api)

    def connect(self, slug: str | None = None, reconnect: bool = False) -> Status:
        slug = slug or self.default_slug
        session = self._session(slug)
        if session is None:
            st = Status("error", "Сначала выберите сеть и зарегистрируйте устройство")
            self._status(slug, st)
            return st
        with session.lock:
            if session.busy:
                return session.status
            session.busy = True
        try:
            return self._connect_locked(session, reconnect)
        finally:
            session.busy = False

    def _connect_locked(self, session: NetworkSession, reconnect: bool) -> Status:
        slug, profile = session.slug, session.profile
        if not profile.enrolled:
            st = Status("error", "Сначала выберите сеть и зарегистрируйте устройство")
            self._status(slug, st)
            return st
        problems = self.preflight(slug)
        if problems:
            st = Status("error", problems[0], detail="\n".join(problems))
            self._status(slug, st)
            self._auto_upload_log(slug)
            return st
        self._status(slug, Status("connecting",
                                  "Переподключение…" if reconnect else "Подключение…"))
        try:
            bundle = self.refresh_config(slug, profile.protocol)
            configs = bundle.get("configs", {})
        except ApiError as exc:
            if not (reconnect and profile.configs.get(profile.protocol)):
                st = Status("error", f"Сервер отклонил подключение: {exc}")
                self._status(slug, st)
                self._auto_upload_log(slug)
                return st
            self.log.warn("core", f"[{slug}] сервер недоступен ({exc}) — "
                                  "использую сохранённый профиль")
            configs = profile.configs
        if profile.office_mode and profile.protocol == "wireguard":
            try:
                wg = configs["wireguard"]
                local_config = office_wireguard_config(wg["config"], profile.office_host,
                                                       profile.network_cidr, profile.vpn_ip)
                configs = {**configs, "wireguard": {**wg, "config": local_config}}
            except (KeyError, ValueError) as exc:
                st = Status("error", f"Режим офиса: {exc}")
                self._status(slug, st)
                self._auto_upload_log(slug)
                return st
        tunnel, error = self._prepare_tunnel(slug, configs, profile.protocol)
        if tunnel is None:
            st = Status("error", error)
            self._status(slug, st)
            self._auto_upload_log(slug)
            return st
        cfg = configs[profile.protocol]
        res = tunnel.up(cfg["config"]) if profile.protocol == "wireguard" else tunnel.up()
        if not res.ok:
            st = Status("error", f"Не удалось подключиться: {res.message}", detail=res.detail)
            self._status(slug, st)
            self._auto_upload_log(slug)
            return st
        # Интерфейс появляется не мгновенно: ждём до 6 с, иначе считаем ошибкой.
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline and not tunnel.alive():
            time.sleep(0.5)
        if not tunnel.alive():
            tunnel.down()
            st = Status("error", "Туннель не поднялся: интерфейс не появился")
            self._status(slug, st)
            self._auto_upload_log(slug)
            return st
        session.tunnel = tunnel
        session.connected_at = time.time()
        session.reconnect_attempts = 0
        session.next_retry_at = 0.0
        profile.last_error = ""
        self.save()
        st = Status("connected", f"Подключено · {profile.name} · {profile.vpn_ip}",
                    meta={"protocol": profile.protocol, "vpn_ip": profile.vpn_ip})
        self._status(slug, st)
        self._start_listener(session)
        self._ensure_monitor()
        return st

    def disconnect(self, slug: str | None = None) -> Status:
        slug = slug or self.default_slug
        session = self.sessions.get(slug)
        if session is None:
            return Status("idle", "Не подключено")
        with session.lock:
            self._stop_listener(session)
            if session.tunnel is not None:
                try:
                    session.tunnel.down()
                except Exception as exc:  # noqa: BLE001 — туннель не должен ронять выход
                    self.log.warn("core", f"[{slug}] ошибка при отключении: {exc}")
            session.tunnel = None
            session.connected_at = 0.0
            session.stats = {}
            session.reconnect_attempts = 0
        st = Status("idle", "Не подключено")
        self._status(slug, st)
        return st

    def disconnect_all(self) -> None:
        for slug in list(self.sessions):
            self.disconnect(slug)

    def connect_all(self, auto_only: bool = True) -> dict[str, Status]:
        """Подключает все сети (по умолчанию — только с флагом auto_connect)."""
        result: dict[str, Status] = {}
        for slug, profile in list(self.state.networks.items()):
            if not profile.enrolled or (auto_only and not profile.auto_connect):
                continue
            result[slug] = self.connect(slug)
        return result

    def is_connected(self, slug: str) -> bool:
        session = self.sessions.get(slug)
        return bool(session and session.connected)

    def connected_slugs(self) -> list[str]:
        return [slug for slug, session in self.sessions.items() if session.connected]

    def shutdown(self) -> None:
        """Останов клиента: снимаем туннели и слушатели."""
        self._stop.set()
        self.disconnect_all()
        monitor, self._monitor = self._monitor, None
        if monitor is not None and monitor.is_alive():
            monitor.join(timeout=3)

    # ------------------------------------------------------------------ #
    # Слушатель теста скорости
    # ------------------------------------------------------------------ #
    def _start_listener(self, session: NetworkSession) -> None:
        if not self.state.speedtest_enabled or session.listener is not None:
            return
        profile = session.profile
        iface = session.tunnel.interface_name if session.tunnel else ""
        ip = adapter_ip(iface) or profile.vpn_ip
        listener = PeerListener(slug=session.slug, vpn_ip=ip, cidr=profile.network_cidr,
                                iface=iface, log=self.log)
        session.listener = listener

        def worker() -> None:
            ok = listener.start()
            if self.events.on_listener:
                self.events.on_listener(session.slug, ok,
                                        f"{ip}:{listener.port}" if ok else "не запущен")

        threading.Thread(target=worker, name=f"cslvpn-listener-{session.slug}",
                         daemon=True).start()

    def _stop_listener(self, session: NetworkSession) -> None:
        listener, session.listener = session.listener, None
        if listener is not None:
            listener.stop()

    # ------------------------------------------------------------------ #
    # Heartbeat, участники, статистика
    # ------------------------------------------------------------------ #
    def send_heartbeat(self, slug: str) -> None:
        session = self.sessions.get(slug)
        if session is None or not session.connected:
            return
        profile = session.profile
        try:
            stats = session.tunnel.stats() if session.tunnel else {}
        except Exception as exc:  # noqa: BLE001 — телеметрия не должна прерывать heartbeat
            self.log.warn("core", f"[{slug}] не удалось собрать статистику: {exc}")
            stats = session.stats
        session.stats = stats
        try:
            self.api.heartbeat(
                profile.agent_token,
                profile.member_id or 0,
                stats.get("rx", 0),
                stats.get("tx", 0),
                endpoint=stats.get("endpoint", ""),
                protocol=profile.protocol,
            )
        except ApiError as exc:
            if exc.status in {401, 403}:
                self._error(f"[{profile.name}] доступ закрыт сервером: {exc}")
                self._status(slug, Status("error", f"Доступ закрыт сервером: {exc}"))
            else:
                self.log.warn("core", f"[{slug}] heartbeat не доставлен: {exc}")
        if self.events.on_stats:
            self.events.on_stats(slug, stats)

    def fetch_peers(self, slug: str) -> dict | None:
        session = self.sessions.get(slug)
        if session is None or not session.connected:
            return None
        try:
            data = self.api.peers(session.profile.agent_token)
        except ApiError as exc:
            session.peers_error = str(exc)
            self.log.warn("core", f"[{slug}] список участников недоступен: {exc}")
            return None
        session.peers = data.get("peers", [])
        session.peers_error = ""
        if self.events.on_peers:
            self.events.on_peers(slug, data)
        return data

    def server_speedtest(self, slug: str | None = None, progress=None):
        profile = self._profile(slug)
        return server_test(profile.speedtest_url, profile.agent_token, progress=progress,
                           log=self.log)

    def peer_speedtest(self, ip: str, progress=None):
        return peer_test(ip, progress=progress, log=self.log)

    def probe_peer(self, ip: str) -> dict:
        return probe(ip)

    # ------------------------------------------------------------------ #
    # Фоновый монитор: heartbeat, участники, контроль живости туннеля
    # ------------------------------------------------------------------ #
    def _ensure_monitor(self) -> None:
        with self._monitor_lock:
            if self._monitor is not None and self._monitor.is_alive():
                return
            self._stop.clear()
            self._monitor = threading.Thread(target=self._monitor_loop, name="cslvpn-monitor",
                                             daemon=True)
            self._monitor.start()

    def _monitor_loop(self) -> None:
        last_hb = last_peers = 0.0
        last_alive = time.monotonic()
        idle_since = 0.0
        while not self._stop.is_set():
            now = time.monotonic()
            slugs = self.connected_slugs()
            if not slugs:
                # Подключений нет — монитор засыпает; поднимется при следующем connect.
                idle_since = idle_since or now
                if now - idle_since > 5:
                    return
            else:
                idle_since = 0.0
                if now - last_hb >= self.heartbeat_interval:
                    last_hb = now
                    for slug in slugs:
                        self.send_heartbeat(slug)
                if now - last_peers >= max(5, self.state.peers_interval):
                    last_peers = now
                    for slug in slugs:
                        self.fetch_peers(slug)
                if now - last_alive >= 20:
                    last_alive = now
                    self._check_alive()
            self._stop.wait(1.0)

    def _check_alive(self) -> None:
        for slug in self.connected_slugs():
            session = self.sessions[slug]
            if session.busy or session.tunnel is None:
                continue
            try:
                alive = session.tunnel.alive()
            except Exception as exc:  # noqa: BLE001
                self.log.warn("core", f"[{slug}] не удалось проверить туннель: {exc}")
                continue
            if alive:
                continue
            self.log.warn("core", f"[{slug}] туннель пропал")
            if not self.state.auto_reconnect:
                self._status(slug, Status("error", "Связь потеряна"))
                continue
            if session.reconnect_attempts >= MAX_RECONNECT_ATTEMPTS:
                self._status(slug, Status("error", "Связь потеряна: переподключение не помогло"))
                continue
            if time.monotonic() < session.next_retry_at:
                continue
            attempt = session.reconnect_attempts
            session.reconnect_attempts += 1
            session.next_retry_at = time.monotonic() + RECONNECT_DELAYS[attempt]
            self._status(slug, Status("connecting",
                                      f"Связь потеряна, переподключение через "
                                      f"{RECONNECT_DELAYS[attempt]} с…"))
            threading.Thread(target=self._reconnect_worker, args=(session, RECONNECT_DELAYS[attempt]),
                             name=f"cslvpn-reconnect-{slug}", daemon=True).start()

    def _reconnect_worker(self, session: NetworkSession, delay: float) -> None:
        if self._stop.wait(delay):
            return
        if not self.state.auto_reconnect or session.connected:
            return
        self.connect(session.slug, reconnect=True)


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
    for line in (config_text or "").splitlines():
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
