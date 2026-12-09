"""Модели данных CSL-VPN.

Схема повторяет понятия Radmin VPN:
  * Network  — «сеть» (аналог Radmin-сети / группы), имеет диапазон адресов;
  * Member   — «клиент» (устройство в сети), привязан к пользователю и узлу;
  * AdminUser— администратор панели;
  * AuditEvent — журнал действий администраторов и агентов;
  * EnrollmentToken — одноразовый токен установки клиента.

Протоколы (WireGuard / SoftEther) описываются отдельной таблицей Listener:
один и тот же узел может одновременно отдавать оба протокола на разных портах.
"""
from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base, UTCDateTime


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_token(nbytes: int = 24) -> str:
    return secrets.token_urlsafe(nbytes)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


class AdminUser(Base, TimestampMixin):
    __tablename__ = "admin_users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="admin")  # admin | operator | readonly
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    @property
    def can_write(self) -> bool:
        return self.role in {"admin", "operator"}

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


class User(Base, TimestampMixin):
    """Пользователь (владелец устройств). В клиенте вводится e-mail+пароль."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(128), default="")
    password_hash: Mapped[str] = mapped_column(String(255), default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    group: Mapped[str] = mapped_column(String(64), default="default")

    members: Mapped[list["Member"]] = relationship(back_populates="user")


class Network(Base, TimestampMixin):
    """Сеть клиентов: сегмент L3 + набор протокольных листенеров."""

    __tablename__ = "networks"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")

    # IPv4-подсеть сети, например 10.90.0.0/24
    cidr: Mapped[str] = mapped_column(String(32))
    # Адрес серверной стороны туннеля (первый хост подсети). Транзитного трафика
    # через сервер нет — это не «шлюз в интернет», а точка входа в сегмент.
    gateway: Mapped[str] = mapped_column(String(32))

    # Локальный сегмент сети на сервере: транзитный трафик не маршрутизируется.
    allow_internet: Mapped[bool] = mapped_column(Boolean, default=False)
    allow_lan: Mapped[bool] = mapped_column(Boolean, default=False)
    dns_servers: Mapped[str] = mapped_column(String(255), default="1.1.1.1, 8.8.8.8")

    # Мастер-пароль сети (хеш pbkdf2): нужен при присоединении; задаётся в панели,
    # может быть сброшен/изменён в любой момент. Пусто — сеть открыта (не рекомендуется).
    master_password_hash: Mapped[str] = mapped_column(String(255), default="")
    master_password_hint: Mapped[str] = mapped_column(String(128), default="")

    # Устарело: PSK для нативного L2TP/IPsec. Протокол удалён из продукта, поле
    # сохранено только ради схемы существующих БД и больше не читается.
    l2tp_psk: Mapped[str] = mapped_column(String(64), default="")

    # Сеть может быть скрыта из списка регистрации, только по приглашению
    is_hidden: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    split_tunnel_cidrs: Mapped[str] = mapped_column(Text, default="")

    members: Mapped[list["Member"]] = relationship(back_populates="network", cascade="all, delete-orphan")
    listeners: Mapped[list["Listener"]] = relationship(back_populates="network", cascade="all, delete-orphan")

    @property
    def split_tunnel_list(self) -> list[str]:
        return [c.strip() for c in self.split_tunnel_cidrs.split(",") if c.strip()]


class Listener(Base, TimestampMixin):
    """Точка приёма подключений: протокол + порт + параметры."""

    __tablename__ = "listeners"
    __table_args__ = (UniqueConstraint("network_id", "protocol", "port", name="uq_listener"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    network_id: Mapped[int] = mapped_column(ForeignKey("networks.id", ondelete="CASCADE"))
    protocol: Mapped[str] = mapped_column(String(32))  # wireguard (единственный транспорт)
    port: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    mode: Mapped[str] = mapped_column(String(16), default="lab")  # lab | real
    options: Mapped[dict] = mapped_column(JSON, default=dict)

    network: Mapped[Network] = relationship(back_populates="listeners")

    def options_json(self) -> str:
        return json.dumps(self.options or {}, ensure_ascii=False)


class Member(Base, TimestampMixin):
    """Устройство (клиент) в сети."""

    __tablename__ = "members"
    __table_args__ = (UniqueConstraint("network_id", "vpn_ip", name="uq_member_ip"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    network_id: Mapped[int] = mapped_column(ForeignKey("networks.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    hostname: Mapped[str] = mapped_column(String(128))
    device_os: Mapped[str] = mapped_column(String(32), default="")  # windows | linux | macos
    device_arch: Mapped[str] = mapped_column(String(16), default="")
    device_id: Mapped[str] = mapped_column(String(64), default="")  # устойчивый HWID

    vpn_ip: Mapped[str] = mapped_column(String(32))
    # исходные данные WireGuard
    wg_public_key: Mapped[str] = mapped_column(String(64), default="")
    # приватный ключ клиента хранится только в зашифрованном виде (AES-GCM),
    # чтобы администратор мог повторно выдать конфиг; отключается CSLVPN_STORE_KEYS=0
    wg_private_key_enc: Mapped[str] = mapped_column(Text, default="")
    wg_preshared_key: Mapped[str] = mapped_column(String(64), default="")
    # SoftEther: логин/пароль виртуального хаба
    se_username: Mapped[str] = mapped_column(String(64), default="")
    se_password: Mapped[str] = mapped_column(String(128), default="")

    protocol: Mapped[str] = mapped_column(String(32), default="wireguard")
    status: Mapped[str] = mapped_column(String(16), default="offline")  # online | offline | blocked
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_handshake_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_endpoint: Mapped[str] = mapped_column(String(64), default="")
    rx_bytes: Mapped[int] = mapped_column(Integer, default=0)
    tx_bytes: Mapped[int] = mapped_column(Integer, default=0)

    notes: Mapped[str] = mapped_column(Text, default="")
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    network: Mapped[Network] = relationship(back_populates="members")
    user: Mapped[User | None] = relationship(back_populates="members")

    @property
    def is_blocked(self) -> bool:
        return self.status == "blocked"

    @property
    def is_expired(self) -> bool:
        return self.expires_at is not None and self.expires_at < utcnow()


class EnrollmentToken(Base, TimestampMixin):
    """Токен, который установщик клиента обменивает на конфигурацию."""

    __tablename__ = "enrollment_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    token: Mapped[str] = mapped_column(String(64), unique=True, index=True, default=new_token)
    network_id: Mapped[int] = mapped_column(ForeignKey("networks.id", ondelete="CASCADE"))
    created_by_admin_id: Mapped[int | None] = mapped_column(ForeignKey("admin_users.id"), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    used_by_member_id: Mapped[int | None] = mapped_column(ForeignKey("members.id"), nullable=True)
    max_uses: Mapped[int] = mapped_column(Integer, default=1)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    note: Mapped[str] = mapped_column(String(255), default="")

    network: Mapped[Network] = relationship()


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(128), default="system")
    source: Mapped[str] = mapped_column(String(32), default="web")  # web | api | agent | system
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(128), default="")
    details: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(64), default="")


class AgentNode(Base, TimestampMixin):
    """Узел-исполнитель (сервер с WireGuard/SoftEther)."""

    __tablename__ = "agent_nodes"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    address: Mapped[str] = mapped_column(String(64))
    region: Mapped[str] = mapped_column(String(64), default="default")
    public_key: Mapped[str] = mapped_column(String(64), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class ServerPeerKey(Base):
    """Служебная таблица для серверного ключа WireGuard (одна запись)."""

    __tablename__ = "server_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True)
    private_key: Mapped[str] = mapped_column(String(64))
    public_key: Mapped[str] = mapped_column(String(64))


class ExitNode(Base, TimestampMixin):
    """Узел выхода в интернет («через этот сервер — в глобальную сеть»).

    Узел — это сама панель (её публичный адрес) плюс явные разрешения:
      * enabled   — узел предлагается клиентам;
      * allow_internet — транзит трафика в интернет разрешён (MASQUERADE);
      * allowed_cidrs  — кто именно может пользоваться (пусто — только участники
        сетей панели, они и так аутентифицированы ключом WireGuard).
    Трафик участника к 0.0.0.0/0 приходит из его подсети; NAT включается только
    для адресов, прошедших проверку списка сетей.
    """

    __tablename__ = "exit_nodes"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    # Публичный адрес, который клиент указывает в Endpoint профиля.
    public_host: Mapped[str] = mapped_column(String(255), default="")
    # Порт WireGuard для выхода в интернет. Отдельный от сетевых портов,
    # чтобы «интернет через узел» не пересекался с обычной связанностью.
    port: Mapped[int] = mapped_column(Integer, default=51900)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    allow_internet: Mapped[bool] = mapped_column(Boolean, default=True)
    allowed_cidrs: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    # Собственный ключ узла (публичный показывается клиентам)
    wg_public_key: Mapped[str] = mapped_column(String(64), default="")
    wg_private_key_enc: Mapped[str] = mapped_column(Text, default="")
    dns_servers: Mapped[str] = mapped_column(String(255), default="1.1.1.1, 8.8.8.8")

    @property
    def allowed_list(self) -> list[str]:
        return [c.strip() for c in (self.allowed_cidrs or "").replace(";", ",").split(",") if c.strip()]


class NetworkRequest(Base, TimestampMixin):
    """Заявка «создать новую сеть» из установщика клиента (ждёт одобрения админа)."""

    __tablename__ = "network_requests"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    cidr: Mapped[str] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(Text, default="")
    email: Mapped[str] = mapped_column(String(254), default="")
    device_hostname: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending | approved | rejected
    reviewed_by: Mapped[str] = mapped_column(String(64), default="")
    network_id: Mapped[int | None] = mapped_column(ForeignKey("networks.id", ondelete="SET NULL"), nullable=True)
