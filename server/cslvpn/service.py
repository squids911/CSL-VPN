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
from .protocols import (
    ALL_PROTOCOLS,
    IKE_UDP_PORT,
    NATIVE_PROTOCOLS,
    SOFTETHER_PROTOCOLS,
    NativeL2TPAdapter,
    SoftEtherAdapter,
    WireGuardAdapter,
)

# Политика заказчика: все протоколы включаются сразу при создании сети.
DEFAULT_PROTOCOLS = [
    "wireguard",
    "softether-sstp",
    "softether-l2tp",
    "softether-openvpn",
    "softether-udp",
    "l2tp-ipsec",
]

# Порты, общие для платформы: сеть №N занимает базовый порт + N (WireGuard и нативный L2TP).
WG_PORT_BASE = 51820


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
def _se_password(member: Member) -> str:
    """Пароль учётной записи устройства (расшифровывается из БД)."""
    if not member.se_password:
        return ""
    try:
        return unseal(settings.secret_key, member.se_password, b"softether")
    except Exception:  # noqa: BLE001
        return ""


def _l2tp_local_ip(net: Network) -> str:
    """Адрес серверной стороны L2TP-туннеля внутри служебного диапазона."""
    return f"10.255.255.{min(254, max(2, net.id + 1))}"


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
        l2tp_psk=safe_token(18).replace("-", "").replace("_", "")[:24],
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
            port_for_protocol = SOFTETHER_PROTOCOLS[proto]["port"]
            if proto == "softether-sstp":
                port_for_protocol = settings.sstp_port
            db.add(
                Listener(
                    network_id=net.id,
                    protocol=proto,
                    port=port_for_protocol,
                    mode=settings.softether_mode,
                    options={"hub": f"CSL_{net.slug.upper().replace('-', '_')}"},
                )
            )
        elif proto in NATIVE_PROTOCOLS:
            # Порт IKE (UDP 500/4500) и LNS общие для узла, поэтому фактически
            # нативный L2TP обслуживает одну сеть (обычно первую). Остальным сетям
            # остаётся L2TP через SoftEther — панель предупреждает об этом.
            db.add(
                Listener(
                    network_id=net.id,
                    protocol=proto,
                    port=IKE_UDP_PORT,
                    mode=settings.l2tp_mode,
                    options={"psk": net.l2tp_psk, "local_ip": _l2tp_local_ip(net)},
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
                # DNS в серверном конфиге не нужен: wg-quick прописал бы его
                # в systemd-resolved самого сервера и сломал бы ему разрешение имён
            )
            result["wireguard"] = conf.text
            try:
                adapter.apply(conf)
            except Exception as exc:  # noqa: BLE001 — применение не должно ломать выдачу
                result["wireguard.error"] = str(exc)
        elif lst.protocol in NATIVE_PROTOCOLS:
            adapter = NativeL2TPAdapter(network.slug, lst.mode, port=lst.port)
            accounts = [
                {"username": m.se_username, "password": _se_password(m)}
                for m in members
                if m.se_username
            ]
            files = adapter.render_server_files(
                cidr=network.cidr,
                gateway=network.gateway,
                psk=network.l2tp_psk or settings.l2tp_psk,
                accounts=accounts,
                local_ip=(lst.options or {}).get("local_ip") or _l2tp_local_ip(network),
                dns=network.dns_servers,
            )
            result["l2tp-ipsec"] = files["xl2tpd"].text + "\n# ipsec\n" + files["ipsec"].text
            try:
                adapter.apply(files)
            except Exception as exc:  # noqa: BLE001
                result["l2tp-ipsec.error"] = str(exc)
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
        # По умолчанию туннель несёт только адреса сети (связанность внутри
        # подсети). Транзит в интернет и в LAN клиента включается опционально.
        allowed_parts = [network.cidr]
        if network.allow_internet:
            allowed_parts = ["0.0.0.0/0"]
        allowed_parts += network.split_tunnel_list
        if network.allow_lan:
            allowed_parts += ["192.168.0.0/16", "172.16.0.0/12"]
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
    l2tp_lst = listeners.get("l2tp-ipsec")
    if l2tp_lst:
        adapter = NativeL2TPAdapter(network.slug, l2tp_lst.mode, port=l2tp_lst.port)
        bundles["l2tp-ipsec"] = {
            "protocol": "l2tp-ipsec",
            "filename": f"cslvpn-{network.slug}-{member.hostname}.l2tp.txt",
            "config": adapter.render_client_profile(
                host=host,
                username=member.se_username,
                password=secrets_out.get("se_password") or _se_password(member),
                psk=network.l2tp_psk or settings.l2tp_psk,
                network_name=network.name,
            ),
            "description": (
                f"Нативный L2TP/IPsec · UDP 500/4500 · "
                "Windows 10/11 (без ПО), Android, iOS"
            ),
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
    """Готовый набор для Android: WireGuard (QR + .conf), L2TP/IPsec PSK, SSTP, OpenVPN.

    Android не поддерживает SoftEther-клиент и OpenVPN «из коробки», поэтому:
      * WireGuard — официальное приложение (импорт .conf или QR);
      * L2TP/IPsec PSK — системный VPN Android (Настройки → VPN), без установки ПО;
      * SSTP — приложение-клиент SSTP (например, «SSTP Client»), профиль ниже;
      * OpenVPN — «OpenVPN for Android» с inline-профилем.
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
            "1. Установите WireGuard из Google Play (или используйте системный VPN для L2TP/IPsec).",
            "2. Отсканируйте QR-код либо импортируйте .conf в приложение WireGuard.",
            "3. Для L2TP/IPsec: Настройки Android → Сеть и интернет → VPN → L2TP/IPsec PSK.",
            "4. Для OpenVPN: приложение «OpenVPN for Android» + профиль из панели.",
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

    l2tp = bundle["configs"].get("l2tp-ipsec")
    if l2tp:
        p = _profile_params(l2tp["config"])
        out["protocols"]["l2tp-ipsec"] = {
            "label": "L2TP/IPsec PSK (системный VPN Android)",
            "app": "system",
            "host": p.get("host", server_endpoint()),
            "username": p.get("username", ""),
            "password": p.get("password", ""),
            "psk": p.get("presharedkey", ""),
            "type": "L2TP/IPsec PSK",
        }
        if settings.qr_enabled:
            out["l2tp_qr_svg"] = qr_svg(
                f"L2TP/IPsec\n{out['protocols']['l2tp-ipsec']['host']}\n"
                f"{out['protocols']['l2tp-ipsec']['username']}\n"
                f"{out['protocols']['l2tp-ipsec']['password']}\n"
                f"PSK {out['protocols']['l2tp-ipsec']['psk']}"
            )

    sstp = bundle["configs"].get("softether-sstp")
    if sstp:
        p = _profile_params(sstp["config"])
        out["protocols"]["softether-sstp"] = {
            "label": "SSTP (сторонний клиент Android, обход DPI)",
            "app": "third-party",
            "host": p.get("host", server_endpoint()),
            "port": p.get("port", "443"),
            "username": p.get("username", ""),
            "password": p.get("password", ""),
            "note": "Порт 443/TCP; проверка сертификата включена. Приложение: «SSTP Client» / strongSwan.",
        }

    ovpn = bundle["configs"].get("softether-openvpn")
    if ovpn:
        p = _profile_params(ovpn["config"])
        out["protocols"]["softether-openvpn"] = {
            "label": "OpenVPN (OpenVPN for Android)",
            "app": "de.blinkt.openvpn",
            "host": p.get("host", server_endpoint()),
            "port": p.get("port", "1194"),
            "username": p.get("username", ""),
            "password": p.get("password", ""),
            "note": "Импортируйте профиль .ovpn из панели; логин/пароль — из этого блока.",
        }

    return out
