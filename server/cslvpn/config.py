"""Конфигурация сервера CSL-VPN.

Все параметры читаются из переменных окружения (файл /etc/cslvpn/server.env
в продакшене), значения по умолчанию пригодны для локальной разработки.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "").strip())
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    # --- общее ---
    base_dir: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent)
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("CSLVPN_DATA", "data")).resolve())
    domain: str = os.getenv("CSLVPN_DOMAIN", "v.csl.by")
    public_url: str = os.getenv("CSLVPN_PUBLIC_URL", "https://v.csl.by")
    # Проверка заголовка Host: "*" — за reverse-proxy с произвольным именем
    # (Nginx Proxy Manager), либо список доменов через запятую.
    trusted_hosts: str = os.getenv("CSLVPN_TRUSTED_HOSTS", "")
    # Direct peers explicitly authorized to supply proxy headers. Empty means
    # no proxy is trusted; never accept headers merely because they exist.
    trusted_proxy_nets: str = os.getenv("CSLVPN_TRUSTED_PROXY_NETS", "")
    # Доступ к панели управления: список подсетей через запятую (CIDR).
    # Пусто — без ограничений. Клиентский API, /install и скачивание файлов
    # остаются доступными откуда угодно.
    admin_allowed_nets: str = os.getenv("CSLVPN_ADMIN_ALLOWED_NETS", "")

    # --- БД ---
    database_url: str = os.getenv("CSLVPN_DB", "")

    # --- безопасность ---
    secret_key: str = os.getenv("CSLVPN_SECRET", "dev-insecure-change-me")
    session_cookie: str = "cslvpn_session"
    session_ttl: int = _env_int("CSLVPN_SESSION_TTL", 8 * 3600)
    access_token_ttl: int = _env_int("CSLVPN_TOKEN_TTL", 3600)
    enroll_token_ttl: int = _env_int("CSLVPN_ENROLL_TTL", 30 * 24 * 3600)
    # Secure у cookie сессии:
    #   auto (по умолчанию) — Secure только если запрос пришёл по HTTPS;
    #   1 / always         — всегда (только за HTTPS-прокси);
    #   0 / never          — никогда (стенд по http://<IP>:8080).
    # «auto» избавляет от классической ошибки: включили Secure, зашли по http —
    # браузер молча выбрасывает cookie и вход не срабатывает.
    cookie_secure_mode: str = os.getenv("CSLVPN_COOKIE_SECURE", "auto").strip().lower()

    @property
    def cookie_secure(self) -> bool:
        return self.cookie_secure_mode in {"1", "true", "yes", "on", "always"}

    def cookie_secure_for(self, request) -> bool:
        """Secure-флаг для конкретного запроса."""
        if self.cookie_secure_mode in {"0", "false", "no", "off", "never"}:
            return False
        if self.cookie_secure_mode in {"1", "true", "yes", "on", "always"}:
            return True
        # auto: схема уже проверена middleware доверенного прокси.
        # Uvicorn должен быть запущен с --no-proxy-headers.
        return request.url.scheme == "https"
    login_max_attempts: int = _env_int("CSLVPN_LOGIN_ATTEMPTS", 8)
    # Минимальная длина пароля администратора панели (по умолчанию 8)
    password_min_length: int = _env_int("CSLVPN_PASSWORD_MIN", 8)
    login_lock_seconds: int = _env_int("CSLVPN_LOGIN_LOCK", 900)

    # --- сеть / протоколы ---
    server_hostname: str = os.getenv("CSLVPN_HOSTNAME", os.uname().nodename if hasattr(os, "uname") else "server")
    wg_mode: str = os.getenv("CSLVPN_WG_MODE", "lab")  # lab | real
    wg_interface_prefix: str = os.getenv("CSLVPN_WG_PREFIX", "csl")
    wg_base_port: int = _env_int("CSLVPN_WG_PORT", 51820)
    softether_mode: str = os.getenv("CSLVPN_SE_MODE", "lab")  # lab | real
    l2tp_mode: str = os.getenv("CSLVPN_L2TP_MODE", "lab")  # lab | real (xl2tpd + strongSwan)
    # IPsec PSK. В стеке softether он общий для всего узла (SoftEther держит
    # один PSK и один IKE-сервер на UDP 500/4500), в стеке native — запасной
    # для сетей без собственного l2tp_psk. Установщик генерирует случайный.
    l2tp_psk: str = os.getenv("CSLVPN_L2TP_PSK", "cslvpn-l2tp-psk")
    # Стек L2TP/IPsec на узле:
    #   native    — xl2tpd + strongSwan (один LNS, обслуживает одну сеть);
    #   softether — встроенная функция L2TP/IPsec в SoftEther (любое число сетей).
    # Оба используют UDP 500/4500, поэтому одновременно работать не могут.
    l2tp_stack: str = os.getenv("CSLVPN_L2TP_STACK", "softether").strip().lower()
    # Подсети LAN сервера через запятую: их получают клиенты сетей с allow_lan
    # (маршруты WireGuard и правила firewall). Пусто — определять нечего.
    lan_subnets: str = os.getenv("CSLVPN_LAN_SUBNETS", "")
    # Трансляция адресов при выходе VPN-клиентов в LAN сервера:
    #   1 — masquerade на внешнем интерфейсе (работает без маршрута на шлюзе LAN,
    #       но в LAN не видно, какой клиент обращался);
    #   0 — маршрутизация без NAT: на шлюзе LAN нужен статический маршрут
    #       в подсети VPN через этот сервер.
    lan_nat: bool = _env_bool("CSLVPN_LAN_NAT", True)
    # Порт SSTP по умолчанию для новых сетей. TLS панели обслуживает Nginx Proxy
    # Manager (443/tcp занят им), поэтому SSTP по умолчанию — 4443.
    sstp_port: int = _env_int("CSLVPN_SSTP_PORT", 4443)
    # Порт панели внутри туннеля: по нему клиент меряет скорость до сервера.
    # Публичный 443 обслуживает Nginx Proxy Manager, а в туннеле панель доступна
    # напрямую (uvicorn слушает 0.0.0.0:<panel_port>).
    panel_port: int = _env_int("CSLVPN_PANEL_PORT", 8080)
    # Мастер-пароль сети: единый секрет на присоединение (аналог пароля сети в Radmin VPN)
    require_master_password: bool = _env_bool("CSLVPN_MASTER_PASSWORD_REQUIRED", True)
    public_network_requests_fallback: bool = _env_bool("CSLVPN_REQUESTS_FALLBACK", False)
    store_client_keys: bool = _env_bool("CSLVPN_STORE_KEYS", True)
    vpncmd_path: str = os.getenv("CSLVPN_VPNCMD", "/usr/local/libexec/softether/vpncmd/vpncmd")
    # Пароль администратора SoftEther (пусто — без пароля, как после установки)
    softether_password: str = os.getenv("CSLVPN_SE_PASSWORD", "")
    # TLS-сертификат для SSTP/OpenVPN в SoftEther: fullchain и ключ в PEM.
    # Reconciler загружает их в SoftEther при изменении файлов.
    se_cert: str = os.getenv("CSLVPN_SE_CERT", "")
    se_key: str = os.getenv("CSLVPN_SE_KEY", "")
    heartbeat_online_seconds: int = _env_int("CSLVPN_HEARTBEAT_ONLINE", 120)

    # --- клиентские сборки ---
    client_version: str = os.getenv("CSLVPN_CLIENT_VERSION", "0.1.0")
    downloads_dir: Path = field(default_factory=lambda: Path(os.getenv("CSLVPN_DOWNLOADS", "data/downloads")).resolve())

    # --- демо ---
    demo_mode: bool = _env_bool("CSLVPN_DEMO", True)
    # --- Android / QR ---
    qr_enabled: bool = _env_bool("CSLVPN_QR", True)

    @property
    def native_l2tp(self) -> bool:
        """True — L2TP/IPsec обслуживает xl2tpd + strongSwan, а не SoftEther."""
        return self.l2tp_stack == "native"

    @property
    def lan_subnet_list(self) -> list[str]:
        return [c.strip() for c in self.lan_subnets.split(",") if c.strip()]

    @property
    def resolved_db_url(self) -> str:
        return self.database_url or f"sqlite:///{(self.data_dir / 'cslvpn.db').as_posix()}"

    def _path_writable(self, path: Path) -> bool:
        """Можно ли писать в каталог (или создать его), не меняя мир вокруг."""
        probe = path
        while not probe.exists():
            parent = probe.parent
            if parent == probe:  # дошли до /
                return False
            probe = parent
        return os.access(str(probe), os.W_OK)

    def _fallback_data_dir(self) -> Path:
        """Куда писать, если настроенный каталог недоступен.

        1) CSLVPN_DATA из server.env — боевой вариант;
        2) если окружение не пришло (sudo без сохранения env, ручной запуск из
           чужого каталога) — /var/lib/cslvpn, а не data/ внутри кода;
        3) последний шанс — каталог пользователя.
        """
        candidates = [Path("/var/lib/cslvpn"), Path.home() / ".cslvpn", Path.cwd() / ".cslvpn"]
        for candidate in candidates:
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if self._path_writable(resolved):
                return resolved
        return self.data_dir

    def prepare(self) -> None:
        """Создать каталоги данных, не падая на правах.

        Каталог кода (/opt/cslvpn) принадлежит root, поэтому попытка сделать
        «data» рядом с кодом — это всегда ошибка конфигурации. Раньше она роняла
        импорт приложения с PermissionError и ломала всю установку; теперь
        выбирается реально доступный каталог, а причина печатается в stderr.
        """
        data_dir, downloads_dir = self.data_dir, self.downloads_dir
        try:
            for path in (data_dir, downloads_dir):
                path.mkdir(parents=True, exist_ok=True)
            return
        except (PermissionError, OSError) as exc:
            fallback = self._fallback_data_dir()
            if fallback == data_dir:
                raise
            print(
                f"[cslvpn] каталог данных {data_dir} недоступен ({exc}); "
                f"использую {fallback}. Задайте CSLVPN_DATA в /etc/cslvpn/server.env.",
                file=sys.stderr,
            )
            # dataclass frozen — меняем поля через object.__setattr__
            object.__setattr__(self, "data_dir", fallback)
            object.__setattr__(self, "downloads_dir", fallback / "downloads")
            self.data_dir.mkdir(parents=True, exist_ok=True)
            self.downloads_dir.mkdir(parents=True, exist_ok=True)


settings = Settings()
