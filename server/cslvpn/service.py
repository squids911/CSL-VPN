"""Бизнес-логика: сети, клиенты, токены выдачи, аудит."""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import ipam
from .config import settings
from .crypto import hash_password, safe_token, seal, unseal, verify_password, wg_generate_keypair, wg_psk
from .models import (
    AdminUser,
    AuditEvent,
    EnrollmentToken,
    Listener,
    Member,
    Network,
    ServerPeerKey,
    User,
    utcnow,
)
from .protocols import ALL_PROTOCOLS, SOFTETHER_PROTOCOLS, WireGuardAdapter

# CSL-VPN — WireGuard-only. Сеть получает ровно один листенер WireGuard;
# остальные протоколы (SSTP/L2TP/OpenVPN/SoftEther, нативный L2TP на
# xl2tpd + strongSwan) удалены из продукта вместе с адаптерами.
DEFAULT_PROTOCOLS = ["wireguard"]

# Порты, общие для платформы: сеть №N занимает базовый порт + N.
WG_PORT_BASE = 51820


def default_protocols() -> list[str]:
    """Протоколы, включаемые при создании сети (всегда только WireGuard)."""
    return list(DEFAULT_PROTOCOLS)


def unsupported_protocols() -> set[str]:
    """Протоколы, отвергаемые продуктом (всё, кроме WireGuard)."""
    return {p for p in ALL_PROTOCOLS if p != "wireguard"} | {
        "softether-sstp", "softether-l2tp", "softether-openvpn", "softether-udp", "l2tp-ipsec",
    }


def softether_enabled(network: Network) -> bool:
    """Совместимость: после WG-only протоколов SoftEther не бывает."""
    return False


def slugify(name: str) -> str:
    translit = {
        "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh",
        "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o",
        "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "h", "ц": "ts",
        "ч": "ch", "ш": "sh", "щ": "sch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu",
        "я": "ya",
    }
    out = "".join(translit.get(ch, ch) for ch in name.lower())
    out = re.sub(r"[^a-z0-9]+", "-", out).strip("-")
    return out or f"net-{secrets.token_hex(3)}"


def audit(
    db: Session,
    *,
    actor: str,
    action: str,
    target: str = "",
    details: str = "",
    source: str = "web",
    ip: str = "",
) -> AuditEvent:
    ev = AuditEvent(actor=actor, action=action, target=target, details=details, source=source, ip=ip)
    db.add(ev)
    db.flush()
    return ev


def enum_networks(db: Session, only_active: bool = True, include_hidden: bool = False) -> list[Network]:
    stmt = select(Network).order_by(Network.name)
    if only_active:
        stmt = stmt.where(Network.is_active.is_(True))
    if not include_hidden:
        stmt = stmt.where(Network.is_hidden.is_(False))
    return list(db.scalars(stmt))


def network_by_slug(db: Session, slug: str) -> Network | None:
    return db.scalar(select(Network).where(Network.slug == slug))


def used_ips(db: Session, network: Network) -> list[str]:
    return list(db.scalars(select(Member.vpn_ip).where(Member.network_id == network.id)))


def member_ip_pool(network: Network) -> str | None:
    """Подсеть, из которой выдаются адреса участников (None — вся подсеть).

    Если в сети включены протоколы SoftEther, верхняя половина подсети
    выделена под клиентов SoftEther (см. ipam.hub_plan), поэтому участники
    WireGuard получают адреса только из нижней половины.
    """
    if False:  # softether-пул удалён вместе с протоколом
        plan = ipam.hub_plan(network.cidr)
        if plan is not None:
            return str(plan.wg_net)
    return None


def allocate_member_ip(db: Session, network: Network, requested: str | None = None) -> str:
    return ipam.allocate(network.cidr, used_ips(db, network), network.gateway, requested,
                         pool=member_ip_pool(network))


def members_online(db: Session, network: Network) -> int:
    return db.scalar(
        select(func.count(Member.id)).where(
            Member.network_id == network.id, Member.status == "online"
        )
    ) or 0


def member_count(db: Session, network: Network) -> int:
    return db.scalar(select(func.count(Member.id)).where(Member.network_id == network.id)) or 0


def server_keys(db: Session) -> ServerPeerKey:
    key = db.scalar(select(ServerPeerKey).where(ServerPeerKey.name == "default"))
    if key is None:
        priv, pub = wg_generate_keypair()
        key = ServerPeerKey(name="default", private_key=priv, public_key=pub)
        db.add(key)
        db.commit()
        db.refresh(key)
    return key


def server_endpoint() -> str:
    return settings.domain


def wg_port_for(network_id: int) -> int:
    return settings.wg_base_port + network_id


# --------------------------------------------------------------------------- #
# Сети
# --------------------------------------------------------------------------- #
def se_password_of(member: Member) -> str:
    """Совместимость: после WG-only учётных записей SoftEther нет."""
    return ""


def normalize_password(password: str) -> str:
    """Каноническая форма мастер-пароля: без пробелов/дефисов, в верхнем регистре.

    Пользователю не нужно помнить, ставил ли он дефисы и в каком регистре —
    «CSL-OFFICE-2026» и «csloffice2026» равнозначны.
    """
    return "".join(ch for ch in password.upper() if ch.isalnum())


def check_master_password(net: Network, password: str, token_ok: bool = False) -> tuple[bool, str]:
    """Проверяет право присоединения к сети.

    Приоритет: действующий токен-приглашение > мастер-пароль.
    Пароль принимается по нескольким формам, чтобы пользователю было удобно:
    точное значение, без дефисов/пробелов и в верхнем регистре.
    """
    if token_ok:
        return True, ""
    if not net.master_password_hash:
        if settings.require_master_password:
            return False, "Для этой сети не задан мастер-пароль — обратитесь к администратору"
        return True, ""
    if not password:
        return False, "Требуется мастер-пароль сети"
    variants = {password.strip(), normalize_password(password)}
    for candidate in variants:
        if candidate and verify_password(candidate, net.master_password_hash):
            return True, ""
    return False, "Неверный мастер-пароль сети"


def set_master_password(db: Session, net: Network, password: str, hint: str = "", admin: str = "system") -> None:
    net.master_password_hash = hash_password(normalize_password(password)) if password else ""
    net.master_password_hint = hint
    audit(db, actor=admin, action="network.master_password", target=net.name,
          details="установлен" if password else "сброшен")
    db.commit()


def create_network(
    db: Session,
    *,
    name: str,
    cidr: str,
    description: str = "",
    allow_internet: bool = False,
    allow_lan: bool = False,
    dns_servers: str = "1.1.1.1, 8.8.8.8",
    split_tunnel_cidrs: str = "",
    is_hidden: bool = False,
    protocols: list[str] | None = None,
    master_password: str = "",
    master_password_hint: str = "",
    admin: str = "system",
) -> Network:
    ipam.validate_network_cidr(cidr)
    for existing in db.scalars(select(Network)):
        if ipam.overlaps(existing.cidr, cidr):
            raise ValueError(f"Подсеть пересекается с сетью «{existing.name}» ({existing.cidr})")

    slug = slugify(name)
    if db.scalar(select(Network).where(Network.slug == slug)):
        raise ValueError("Сеть с таким именем уже существует")

    net = Network(
        name=name,
        slug=slug,
        description=description,
        cidr=cidr,
        gateway=ipam.gateway_for(cidr),
        master_password_hash=hash_password(normalize_password(master_password)) if master_password else "",
        master_password_hint=master_password_hint,
        allow_internet=allow_internet,
        allow_lan=allow_lan,
        dns_servers=dns_servers,
        split_tunnel_cidrs=split_tunnel_cidrs,
        is_hidden=is_hidden,
    )
    db.add(net)
    db.flush()

    # WireGuard-only: сеть всегда получает ровно один листенер WireGuard.
    # Запрошенные «другие протоколы» (старые формы, API-клиенты) отбрасываются
    # и просто фиксируются в журнале.
    requested = list(protocols) if protocols else default_protocols()
    skipped = [p for p in requested if p in unsupported_protocols() or p != "wireguard"]
    db.add(Listener(network_id=net.id, protocol="wireguard", port=wg_port_for(net.id),
                    mode=settings.wg_mode))
    db.flush()
    details = f"cidr={cidr}; wireguard-only"
    if skipped:
        details += f"; отклонены (в продукте только WireGuard): {', '.join(skipped)}"
    audit(db, actor=admin, action="network.create", target=net.name, details=details)
    db.commit()
    db.refresh(net)
    return net


def render_network_server_config(db: Session, network: Network) -> dict:
    """Формирует серверный конфиг WireGuard для сети (единственный протокол)."""
    keys = server_keys(db)
    members = list(db.scalars(select(Member).where(Member.network_id == network.id)))
    result: dict[str, str] = {}
    for lst in db.scalars(select(Listener).where(Listener.network_id == network.id, Listener.enabled.is_(True))):
        if lst.protocol != "wireguard":
            continue
        adapter = WireGuardAdapter(f"{settings.wg_interface_prefix}{network.id}", lst.mode)
        peers = [
            {
                "member_id": m.id,
                "hostname": m.hostname,
                "public_key": m.wg_public_key,
                "preshared_key": m.wg_preshared_key,
                "vpn_ip": m.vpn_ip,
                "blocked": m.is_blocked,
            }
            for m in members
            if m.wg_public_key
        ]
        conf = adapter.render_server_config(
            private_key=keys.private_key,
            listen_port=lst.port,
            address=f"{network.gateway}/{ipam.parse_cidr(network.cidr).prefixlen}",
            peers=peers,
            # DNS в серверном конфиге не нужен: wg-quick прописал бы его
            # в systemd-resolved самого сервера и сломал бы ему разрешение имён
        )
        result["wireguard"] = conf.text
        try:
            adapter.apply(conf)
        except Exception as exc:  # noqa: BLE001 — применение не должно ломать выдачу
            result["wireguard.error"] = str(exc)
    return result


# --------------------------------------------------------------------------- #
# Клиенты
# --------------------------------------------------------------------------- #
def _unique_hostname(db: Session, network: Network, hostname: str) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", hostname).strip("-")[:100] or "device"
    candidate = base
    i = 2
    while db.scalar(
        select(Member).where(Member.network_id == network.id, Member.hostname == candidate)
    ):
        candidate = f"{base}-{i}"
        i += 1
    return candidate


def create_member(
    db: Session,
    *,
    network: Network,
    hostname: str,
    device_os: str = "",
    device_arch: str = "",
    device_id: str = "",
    protocol: str = "wireguard",
    requested_ip: str | None = None,
    user: User | None = None,
    admin: str = "system",
    expires_days: int | None = None,
) -> tuple[Member, dict]:
    ip = allocate_member_ip(db, network, requested_ip)
    hostname = _unique_hostname(db, network, hostname)

    wg_priv, wg_pub = wg_generate_keypair()
    psk = wg_psk()

    member = Member(
        network_id=network.id,
        user_id=user.id if user else None,
        hostname=hostname,
        device_os=device_os,
        device_arch=device_arch,
        device_id=device_id,
        vpn_ip=ip,
        wg_public_key=wg_pub,
        wg_private_key_enc=seal(settings.secret_key, wg_priv, b"wg-private") if settings.store_client_keys else "",
        wg_preshared_key=psk,
        protocol="wireguard",
        status="offline",
        expires_at=(utcnow() + timedelta(days=expires_days)) if expires_days else None,
    )
    db.add(member)
    db.flush()

    secrets_out = {
        "wg_private_key": wg_priv,
        "wg_public_key": wg_pub,
        "wg_preshared_key": psk,
    }
    audit(
        db,
        actor=admin,
        action="member.create",
        target=f"{network.name}/{hostname}",
        details=f"ip={ip} proto=wireguard os={device_os}",
        source="web" if admin != "agent" else "agent",
    )
    db.commit()
    db.refresh(member)
    return member, secrets_out


def client_bundle(db: Session, member: Member, secrets_out: dict, protocol: str | None = None) -> dict:
    """Собирает конфигурации клиента для всех включённых протоколов сети."""
    network = member.network
    keys = server_keys(db)
    proto = protocol or member.protocol
    host = server_endpoint()
    bundles: dict[str, dict] = {}

    listeners = {
        lst.protocol: lst
        for lst in db.scalars(select(Listener).where(Listener.network_id == network.id, Listener.enabled.is_(True)))
    }

    wg_lst = listeners.get("wireguard")
    if wg_lst and not secrets_out.get("wg_private_key") and member.wg_private_key_enc:
        try:
            secrets_out = dict(secrets_out)
            secrets_out["wg_private_key"] = unseal(settings.secret_key, member.wg_private_key_enc, b"wg-private")
            secrets_out.setdefault("wg_preshared_key", member.wg_preshared_key)
        except Exception:  # noqa: BLE001 — ключ мог быть создан с другим секретом
            secrets_out = dict(secrets_out)
    if wg_lst and secrets_out.get("wg_private_key"):
        adapter = WireGuardAdapter(f"{settings.wg_interface_prefix}{network.id}", wg_lst.mode)
        # По умолчанию туннель несёт только адреса сети (связанность внутри
        # подсети). Транзит в интернет и в LAN клиента включается опционально.
        allowed_parts = [network.cidr]
        if network.allow_internet:
            allowed_parts = ["0.0.0.0/0"]
        allowed_parts += network.split_tunnel_list
        if network.allow_lan:
            # Подсети LAN сервера (CSLVPN_LAN_SUBNETS); без них — частные диапазоны
            allowed_parts += settings.lan_subnet_list or ["192.168.0.0/16", "172.16.0.0/12"]
        # Профиль «выход в интернет через узел»: тот же ключ и адрес, но маршрут
        # 0.0.0.0/0 — клиент включает его вместо сетевого профиля по правому клику.
        exit_parts = ["0.0.0.0/0"]
        allowed_exit = ", ".join(dict.fromkeys(exit_parts))
        allowed = ", ".join(dict.fromkeys(allowed_parts))
        cfg = adapter.render_client_config(
            network_name=network.name,
            client_private_key=secrets_out["wg_private_key"],
            client_address=member.vpn_ip,
            server_public_key=keys.public_key,
            endpoint_host=host,
            endpoint_port=wg_lst.port,
            allowed_ips=allowed,
            dns=network.dns_servers,
            preshared_key=secrets_out["wg_preshared_key"],
            tag=member.hostname,
        )
        bundles["wireguard"] = {
            "protocol": "wireguard",
            "filename": f"cslvpn-{network.slug}-{member.hostname}.conf",
            "config": cfg,
            "description": f"WireGuard UDP {wg_lst.port} · быстрый, нативный клиент",
        }
        # Тот же туннель, но с маршрутом по умолчанию: клиент переключает
        # его через контекстное меню «Выход в интернет через узел сервера».
        exit_cfg = adapter.render_client_config(
            network_name=network.name,
            client_private_key=secrets_out["wg_private_key"],
            client_address=member.vpn_ip,
            server_public_key=keys.public_key,
            endpoint_host=host,
            endpoint_port=wg_lst.port,
            allowed_ips=allowed_exit,
            dns=network.dns_servers,
            preshared_key=secrets_out["wg_preshared_key"],
            tag=f"{member.hostname} · выход в интернет",
        )
        bundles["wireguard-exit"] = {
            "protocol": "wireguard",
            "filename": f"cslvpn-{network.slug}-{member.hostname}-internet.conf",
            "config": exit_cfg,
            "description": "WireGuard · весь трафик через узел (выход в интернет)",
            "kind": "exit",
        }

    return {"active": proto, "configs": bundles}


def member_stats(db: Session, member: Member) -> dict:
    wg_peers: dict = {}
    try:
        adapter = WireGuardAdapter(f"{settings.wg_interface_prefix}{member.network_id}")
        wg_peers = adapter.dump_peer_stats()
    except Exception:  # noqa: BLE001
        pass
    stat = wg_peers.get(member.wg_public_key)
    if stat:
        member.rx_bytes, member.tx_bytes = stat["rx"], stat["tx"]
        member.last_endpoint = stat["endpoint"] or member.last_endpoint
        if stat["handshake"]:
            member.last_handshake_at = datetime.fromtimestamp(stat["handshake"], tz=timezone.utc)
        return {"source": "wireguard", **stat}
    return {"source": "db", "rx": member.rx_bytes, "tx": member.tx_bytes}


# --------------------------------------------------------------------------- #
# Токены установки
# --------------------------------------------------------------------------- #
def create_enrollment_token(
    db: Session, network: Network, *, admin_id: int | None, ttl_days: int = 30,
    max_uses: int = 1, note: str = "",
) -> EnrollmentToken:
    tok = EnrollmentToken(
        token=safe_token(20),
        network_id=network.id,
        created_by_admin_id=admin_id,
        expires_at=utcnow() + timedelta(days=ttl_days),
        max_uses=max_uses,
        note=note,
    )
    db.add(tok)
    db.commit()
    db.refresh(tok)
    return tok


def token_valid(tok: EnrollmentToken) -> tuple[bool, str]:
    if tok.expires_at and tok.expires_at < utcnow():
        return False, "Срок действия токена истёк"
    if tok.uses >= tok.max_uses:
        return False, "Токен уже использован"
    return True, ""


# --------------------------------------------------------------------------- #
# Начальные данные
# --------------------------------------------------------------------------- #
def bootstrap(db: Session) -> None:
    from .seed import seed_demo

    admin_count = db.scalar(select(func.count(AdminUser.id))) or 0
    if admin_count == 0:
        import os

        user = os.getenv("CSLVPN_ADMIN_USER", "admin")
        pwd = os.getenv("CSLVPN_ADMIN_PASSWORD", "")
        generated = False
        if not pwd:
            # Демо/стенд: удобный пароль; боевой контур без CSLVPN_ADMIN_PASSWORD — случайный.
            pwd = "Admin!2345" if settings.demo_mode else safe_token(14)
            generated = not settings.demo_mode
        db.add(AdminUser(username=user, password_hash=hash_password(pwd), role="admin"))
        db.commit()
        if generated:
            import logging

            logging.getLogger("cslvpn").warning(
                "Создан администратор %s со случайным паролем: %s (смените его в /settings)",
                user, pwd,
            )
    if settings.demo_mode and (db.scalar(select(func.count(Network.id))) or 0) == 0:
        seed_demo(db)


# --------------------------------------------------------------------------- #
# Android: onboarding-данные и QR-коды
# --------------------------------------------------------------------------- #
def qr_svg(payload: str, scale: int = 4) -> str:
    """SVG-представление QR-кода (для Android-приложения WireGuard и печати)."""
    try:
        import segno
    except ImportError:  # pragma: no cover - зависимость необязательна
        return ""
    qr = segno.make(payload, error="m")
    return qr.svg_inline(scale=scale, border=2, dark="#0b1016", light="#ffffff")


def _profile_params(text: str) -> dict:
    params: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        params[key.strip().lower()] = value.strip()
    host = params.get("server") or params.get("hostname") or params.get("host", "")
    if ":" in host:
        host, _, port = host.partition(":")
        params["port"] = port
    params["host"] = host
    return params


def android_provisioning(db: Session, member: Member) -> dict:
    """Готовый набор для Android: WireGuard (QR + .conf), включая профиль выхода.

    Android подключается только официальным приложением WireGuard:
      * `wireguard` — связанность устройств сети;
      * `wireguard-exit` — весь трафик через узел (`*-internet.conf`).
    """
    net = member.network
    bundle = client_bundle(db, member, {}, protocol=member.protocol)
    out: dict = {
        "network": {"slug": net.slug, "name": net.name, "cidr": net.cidr, "dns": net.dns_servers},
        "vpn_ip": member.vpn_ip,
        "hostname": member.hostname,
        "protocols": {},
        "recommended": "wireguard",
        "steps": [
            "1. Установите WireGuard из Google Play.",
            "2. Отсканируйте QR-код либо импортируйте .conf в приложение WireGuard.",
            "3. Для выхода в интернет через узел импортируйте второй профиль (*-internet.conf).",
        ],
    }

    wg = bundle["configs"].get("wireguard")
    if wg:
        out["protocols"]["wireguard"] = {
            "label": "WireGuard (официальное приложение)",
            "app": "com.wireguard.android",
            "port": next((l.port for l in net.listeners if l.protocol == "wireguard"), None),
            "host": server_endpoint(),
            "config": wg["config"],
            "filename": wg["filename"],
        }
        if settings.qr_enabled:
            out["wireguard_qr_svg"] = qr_svg(wg["config"])

    exit_cfg = bundle["configs"].get("wireguard-exit")
    if exit_cfg:
        out["protocols"]["wireguard-exit"] = {
            "label": "WireGuard · выход в интернет через узел",
            "app": "com.wireguard.android",
            "port": next((l.port for l in net.listeners if l.protocol == "wireguard"), None),
            "host": server_endpoint(),
            "config": exit_cfg["config"],
            "filename": exit_cfg["filename"],
        }
        if settings.qr_enabled:
            out["wireguard_exit_qr_svg"] = qr_svg(exit_cfg["config"])

    if out["protocols"]:
        return out
