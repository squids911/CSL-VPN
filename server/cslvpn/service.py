"""Бизнес-логика: сети, клиенты, токены выдачи, аудит."""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import ipam
from .config import settings
from .crypto import hash_password, safe_token, seal, unseal, wg_generate_keypair, wg_psk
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
from .protocols import SOFTETHER_PROTOCOLS, SoftEtherAdapter, WireGuardAdapter

DEFAULT_PROTOCOLS = ["wireguard", "softether-sstp", "softether-l2tp"]


# --------------------------------------------------------------------------- #
# Утилиты
# --------------------------------------------------------------------------- #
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
def create_network(
    db: Session,
    *,
    name: str,
    cidr: str,
    description: str = "",
    allow_internet: bool = True,
    allow_lan: bool = False,
    dns_servers: str = "1.1.1.1, 8.8.8.8",
    split_tunnel_cidrs: str = "",
    is_hidden: bool = False,
    protocols: list[str] | None = None,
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
        allow_internet=allow_internet,
        allow_lan=allow_lan,
        dns_servers=dns_servers,
        split_tunnel_cidrs=split_tunnel_cidrs,
        is_hidden=is_hidden,
    )
    db.add(net)
    db.flush()

    protocols = protocols or DEFAULT_PROTOCOLS
    port = wg_port_for(net.id)
    for proto in protocols:
        if proto == "wireguard":
            db.add(Listener(network_id=net.id, protocol=proto, port=port, mode=settings.wg_mode))
        elif proto in SOFTETHER_PROTOCOLS:
            db.add(
                Listener(
                    network_id=net.id,
                    protocol=proto,
                    port=SOFTETHER_PROTOCOLS[proto]["port"],
                    mode=settings.softether_mode,
                    options={"hub": f"CSL_{net.slug.upper().replace('-', '_')}"},
                )
            )
    db.flush()
    audit(db, actor=admin, action="network.create", target=net.name, details=f"cidr={cidr}")
    db.commit()
    db.refresh(net)
    return net


def render_network_server_config(db: Session, network: Network) -> dict:
    """Формирует серверные конфиги для всех включённых листенеров сети."""
    keys = server_keys(db)
    members = list(db.scalars(select(Member).where(Member.network_id == network.id)))
    result: dict[str, str] = {}
    for lst in db.scalars(select(Listener).where(Listener.network_id == network.id, Listener.enabled.is_(True))):
        if lst.protocol == "wireguard":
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
                dns=network.dns_servers,
            )
            result["wireguard"] = conf.text
            try:
                adapter.apply(conf)
            except Exception as exc:  # noqa: BLE001 — применение не должно ломать выдачу
                result["wireguard.error"] = str(exc)
        else:
            hub = (lst.options or {}).get("hub") or f"CSL_{network.slug.upper()}"
            adapter = SoftEtherAdapter(hub, lst.mode)
            prof = adapter.render_hub_profile(
                network_name=network.name,
                cidr=network.cidr,
                members=[{"username": m.se_username, "ip": m.vpn_ip} for m in members],
            )
            result[lst.protocol] = prof.text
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
    ip = ipam.allocate(network.cidr, used_ips(db, network), network.gateway, requested_ip)
    hostname = _unique_hostname(db, network, hostname)

    # всегда генерируем оба набора — клиент выбирает протокол переключением
    wg_priv, wg_pub = wg_generate_keypair()
    psk = wg_psk()
    se_user = f"u{secrets.token_hex(4)}"
    se_pass = safe_token(12)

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
        se_username=se_user,
        se_password=seal(settings.secret_key, se_pass, b"softether"),
        protocol=protocol,
        status="offline",
        expires_at=(utcnow() + timedelta(days=expires_days)) if expires_days else None,
    )
    db.add(member)
    db.flush()

    secrets_out = {
        "wg_private_key": wg_priv,
        "wg_public_key": wg_pub,
        "wg_preshared_key": psk,
        "se_username": se_user,
        "se_password": se_pass,
    }
    audit(
        db,
        actor=admin,
        action="member.create",
        target=f"{network.name}/{hostname}",
        details=f"ip={ip} proto={protocol} os={device_os}",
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
            secrets_out.setdefault("se_username", member.se_username)
        except Exception:  # noqa: BLE001 — ключ мог быть создан с другим секретом
            secrets_out = dict(secrets_out)
    if wg_lst and secrets_out.get("wg_private_key"):
        adapter = WireGuardAdapter(f"{settings.wg_interface_prefix}{network.id}", wg_lst.mode)
        if network.allow_internet and not network.split_tunnel_list:
            allowed = "0.0.0.0/0"
        elif network.split_tunnel_list:
            allowed = ", ".join([network.cidr] + network.split_tunnel_list)
        else:
            allowed = network.cidr
        if network.allow_lan:
            allowed = allowed + ", 192.168.0.0/16, 172.16.0.0/12"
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

    for proto_name, meta in SOFTETHER_PROTOCOLS.items():
        lst = listeners.get(proto_name)
        if not lst:
            continue
        adapter = SoftEtherAdapter((lst.options or {}).get("hub") or f"CSL_{network.slug.upper()}", lst.mode)
        se_password = secrets_out.get("se_password", "")
        if not se_password and member.se_password:
            try:
                se_password = unseal(settings.secret_key, member.se_password, b"softether")
            except Exception:  # noqa: BLE001
                se_password = "<перевыпустите ключи в панели>"
        bundles[proto_name] = {
            "protocol": proto_name,
            "filename": f"cslvpn-{network.slug}-{member.hostname}.{proto_name.split('-')[-1]}.txt",
            "config": adapter.render_client_profile(
                host=host,
                port=lst.port,
                username=secrets_out.get("se_username", member.se_username),
                password=se_password,
                protocol=proto_name,
            ),
            "description": meta["desc"] + f" · {meta['transport']} {lst.port}",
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
        pwd = os.getenv("CSLVPN_ADMIN_PASSWORD", "Admin!2345")
        db.add(AdminUser(username=user, password_hash=hash_password(pwd), role="admin"))
        db.commit()
    if settings.demo_mode and (db.scalar(select(func.count(Network.id))) or 0) == 0:
        seed_demo(db)
