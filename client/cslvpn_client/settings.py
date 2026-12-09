"""Локальные настройки клиента и состояние между запусками.

Устройство может состоять в нескольких сетях одновременно, поэтому всё, что
относится к конкретной сети (токен, адрес, протокол, профили), хранится в
`NetworkProfile`, а `ClientState` держит общие настройки и словарь профилей.
"""
from __future__ import annotations

import json
import os
import platform
import sys
import uuid
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

APP_NAME = "CSL-VPN"
CLIENT_VERSION = "0.3.2"

# Каталог протоколов (единый для GUI и CLI; порядок = порядок в интерфейсе).
PROTOCOLS = [
    ("wireguard", "WireGuard (UDP) — максимальная скорость"),
    ("softether-sstp", "SSTP (TLS) — обход блокировок DPI"),
    ("softether-l2tp", "L2TP/IPsec (SoftEther) + IPsec PSK"),
    ("l2tp-ipsec", "L2TP/IPsec (нативный, сервер xl2tpd)"),
    ("softether-openvpn", "OpenVPN (SoftEther)"),
    ("softether-udp", "SoftEther UDP — низкая задержка"),
]
DEFAULT_SERVER = os.getenv("CSLVPN_SERVER", "https://v.csl.by")


def is_windows() -> bool:
    return sys.platform.startswith("win")


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def is_macos() -> bool:
    return sys.platform == "darwin"


def data_dir() -> Path:
    """Каталог для профилей и состояния.

    Windows: %ProgramData%\\CSL-VPN (системный), Linux/macOS: /etc/cslvpn-client
    при установке пакетом, иначе ~/.config/cslvpn-client (пользовательский режим).
    """
    override = os.getenv("CSLVPN_CLIENT_DATA")
    if override:
        return Path(override)
    if is_windows():
        base = os.getenv("ProgramData", r"C:\ProgramData")
        return Path(base) / "CSL-VPN"
    system_path = Path("/etc/cslvpn-client")
    if os.geteuid() == 0 or os.access(system_path, os.W_OK):
        return system_path
    return Path(os.getenv("XDG_CONFIG_HOME", Path.home() / ".config")) / "cslvpn-client"


def platform_os() -> str:
    if is_windows():
        return "windows"
    if is_macos():
        return "macos"
    return "linux"


def platform_arch() -> str:
    machine = platform.machine().lower()
    return "arm64" if machine in {"aarch64", "arm64"} else "x64"


def device_id() -> str:
    """Стабильный идентификатор устройства (HWID)."""
    raw = ""
    if is_windows():
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                raw = str(winreg.QueryValueEx(key, "MachineGuid")[0])
        except Exception:  # noqa: BLE001
            raw = ""
    elif is_linux():
        for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                raw = Path(candidate).read_text().strip()
                break
            except OSError:
                continue
    if not raw:
        raw = platform.node() + platform.machine()
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"cslvpn:{raw}"))


def hostname() -> str:
    name = platform.node() or "device"
    return name.split(".")[0][:63]


@dataclass
class NetworkProfile:
    """Одна сеть, к которой подключено устройство."""

    slug: str
    name: str = ""
    member_id: int | None = None
    agent_token: str = ""
    vpn_ip: str = ""
    protocol: str = "wireguard"
    network_cidr: str = ""          # подсеть сети: единственный маршрут по умолчанию
    extra_routes: str = ""          # доп. маршруты через VPN (через запятую), без 0.0.0.0/0
    office_mode: bool = False       # локальное подключение к серверу из офиса
    office_host: str = "10.254.100.252"  # внутренний IPv4-адрес сервера
    configs: dict = field(default_factory=dict)
    protocol_info: dict = field(default_factory=dict)
    speedtest_url: str = ""         # адрес панели внутри туннеля (тест скорости до сервера)
    auto_connect: bool = True       # подключать при старте клиента
    collapsed: bool = False         # состояние секции в списке сетей
    last_error: str = ""
    # «Выход в интернет через узел»: весь трафик идёт через сервер.
    # Хранится в профиле, поэтому восстанавливается после перезапуска клиента.
    exit_internet: bool = False
    exit_node: str = ""             # имя узла (сервер / узел из каталога)

    @property
    def enrolled(self) -> bool:
        return bool(self.member_id and self.agent_token)


# Поля старого формата client.json (одна сеть на устройство) — мигрируются в профиль.
_LEGACY_KEYS = (
    "member_id", "agent_token", "network_slug", "network_name", "vpn_ip", "protocol",
    "network_cidr", "extra_routes", "configs", "protocol_info",
)


@dataclass
class ClientState:
    server: str = DEFAULT_SERVER
    invite_token: str = ""
    master_password: str = ""       # не сохраняем; поле для однократного ввода
    platform: str = "desktop"       # desktop | android (Android-обвязка)
    email: str = ""
    # slug сети → профиль; порядок сохраняется (dict в JSON идёт в порядке вставки)
    networks: dict = field(default_factory=dict)

    # --- настройки интерфейса ---
    debug_mode: bool = False  # показывать панель логов и писать журнал в файл
    log_level: str = "DEBUG"  # минимальный уровень для файла и отправки: TRACE..ERROR
    auto_connect: bool = True       # подключать сети с auto_connect при старте
    auto_reconnect: bool = True     # переподключать упавший туннель
    minimize_to_tray: bool = True   # сворачивать в трей вместо закрытия
    start_with_windows: bool = False
    notifications: bool = True
    speedtest_enabled: bool = True  # принимать тесты скорости от участников сети
    peers_interval: int = 15        # период обновления списка участников, с
    theme: str = "dark"
    last_notified_version: str = ""  # про какую новую версию уже напоминали
    window_geometry: str = ""
    last_error: str = ""

    @property
    def enrolled(self) -> bool:
        return any(p.enrolled for p in self.networks.values())

    def profile(self, slug: str) -> NetworkProfile | None:
        return self.networks.get(slug)

    def save(self, path: Path | None = None) -> Path:
        target = path or (data_dir() / "client.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        data = asdict(self)
        data["master_password"] = ""  # секрет не хранится на диске
        target.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target

    @classmethod
    def load(cls, path: Path | None = None) -> "ClientState":
        target = path or (data_dir() / "client.json")
        if not target.exists():
            return cls()
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return cls()
        if not isinstance(data, dict):
            return cls()
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict) -> "ClientState":
        data = dict(data)
        legacy = {key: data.pop(key, None) for key in _LEGACY_KEYS}
        known = {f.name for f in fields(cls)}
        state = cls(**{k: v for k, v in data.items() if k in known})

        raw = data.get("networks") or {}
        if isinstance(raw, dict):
            for slug, item in raw.items():
                profile = _profile_from_dict(str(slug), item)
                if profile is not None:
                    state.networks[profile.slug] = profile

        # Старый формат: одна сеть на устройство.
        if not state.networks and legacy.get("agent_token") and legacy.get("network_slug"):
            slug = str(legacy["network_slug"])
            state.networks[slug] = NetworkProfile(
                slug=slug,
                name=str(legacy.get("network_name") or slug),
                member_id=legacy.get("member_id"),
                agent_token=str(legacy.get("agent_token") or ""),
                vpn_ip=str(legacy.get("vpn_ip") or ""),
                protocol=str(legacy.get("protocol") or "wireguard"),
                network_cidr=str(legacy.get("network_cidr") or ""),
                extra_routes=str(legacy.get("extra_routes") or ""),
                configs=legacy.get("configs") if isinstance(legacy.get("configs"), dict) else {},
                protocol_info=(legacy.get("protocol_info")
                               if isinstance(legacy.get("protocol_info"), dict) else {}),
            )
        return state


def _profile_from_dict(slug: str, item) -> NetworkProfile | None:
    if isinstance(item, NetworkProfile):
        return item
    if not isinstance(item, dict):
        return None
    known = {f.name for f in fields(NetworkProfile)}
    values = {k: v for k, v in item.items() if k in known and k != "slug"}
    values.setdefault("name", slug)
    try:
        return NetworkProfile(slug=str(item.get("slug") or slug), **values)
    except TypeError:
        return None
