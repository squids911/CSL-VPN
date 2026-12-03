"""Конфигурация сервера CSL-VPN.

Все параметры читаются из переменных окружения (файл /etc/cslvpn/server.env
в продакшене), значения по умолчанию пригодны для локальной разработки.
"""
from __future__ import annotations

import os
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
        # auto: ориентируемся на фактическую схему (учитывая X-Forwarded-Proto
        # от Nginx Proxy Manager — uvicorn запущен с --proxy-headers)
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
    l2tp_psk: str = os.getenv("CSLVPN_L2TP_PSK", "cslvpn-l2tp-psk")
    # Порт SSTP по умолчанию для новых сетей. TLS панели обслуживает Nginx Proxy
    # Manager (443/tcp занят им), поэтому SSTP по умолчанию — 4443.
    sstp_port: int = _env_int("CSLVPN_SSTP_PORT", 4443)
    # Мастер-пароль сети: единый секрет на присоединение (аналог пароля сети в Radmin VPN)
    require_master_password: bool = _env_bool("CSLVPN_MASTER_PASSWORD_REQUIRED", True)
    public_network_requests_fallback: bool = _env_bool("CSLVPN_REQUESTS_FALLBACK", False)
    store_client_keys: bool = _env_bool("CSLVPN_STORE_KEYS", True)
    vpncmd_path: str = os.getenv("CSLVPN_VPNCMD", "/usr/local/libexec/softether/vpncmd/vpncmd")
    heartbeat_online_seconds: int = _env_int("CSLVPN_HEARTBEAT_ONLINE", 120)

    # --- клиентские сборки ---
    client_version: str = os.getenv("CSLVPN_CLIENT_VERSION", "0.1.0")
    downloads_dir: Path = field(default_factory=lambda: Path(os.getenv("CSLVPN_DOWNLOADS", "data/downloads")).resolve())

    # --- демо ---
    demo_mode: bool = _env_bool("CSLVPN_DEMO", True)
    # --- Android / QR ---
    qr_enabled: bool = _env_bool("CSLVPN_QR", True)

    @property
    def resolved_db_url(self) -> str:
        return self.database_url or f"sqlite:///{(self.data_dir / 'cslvpn.db').as_posix()}"

    def prepare(self) -> None:
        for path in (self.data_dir, self.downloads_dir):
            path.mkdir(parents=True, exist_ok=True)


settings = Settings()
