"""REST API CSL-VPN.

Публичные (клиентские) маршруты:      /api/v1/*
  GET  /api/v1/networks                      список сетей для выпадающего меню установщика
  POST /api/v1/enroll                        регистрация устройства по токену/коду сети
  POST /api/v1/heartbeat                     телеметрия агента
  GET  /api/v1/me                            профиль устройства и адрес
  POST /api/v1/config                        конфигурация под выбранный протокол
  GET  /api/v1/peers                         участники сети (имя, адрес, онлайн)
  GET  /api/v1/speedtest/down?size=N         поток байт для замера скорости до сервера
  POST /api/v1/speedtest/up                  приём потока байт (замер скорости от клиента)
  GET  /api/v1/client-version                актуальная версия клиента и постоянные ссылки
  POST /api/v1/logs                          приём журнала клиента для диагностики

Административные маршруты (требуют Bearer-токен администратора): /api/admin/*
"""
from __future__ import annotations

import os
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import settings
from .db import get_db
from .downloads import LATEST_PREFIX, latest as latest_artifacts
from .models import (
    EnrollmentToken,
    ExitNode,
    Listener,
    Member,
    Network,
    NetworkRequest,
    User,
    utcnow,
)
from .protocols import ALL_PROTOCOLS, PROTOCOL_LABELS
from .security import client_agent_auth, verify_api_token
from .service import (
    android_provisioning,
    server_endpoint,
    check_master_password,
    client_bundle,
    create_member,
    enum_networks,
    member_count,
    members_online,
    network_by_slug,
    token_valid,
)

router = APIRouter(prefix="/api/v1")


# --------------------------------------------------------------------------- #
# Схемы
# --------------------------------------------------------------------------- #
class NetworkOut(BaseModel):
    slug: str
    name: str
    cidr: str
    description: str
    allow_internet: bool
    protocols: list[str]
    members: int
    online: int
    requires_password: bool = True
    password_hint: str = ""

    @classmethod
    def from_model(cls, net: Network, protocols: list[str], members: int, online: int):
        return cls(
            slug=net.slug,
            name=net.name,
            cidr=net.cidr,
            description=net.description,
            allow_internet=net.allow_internet,
            protocols=protocols,
            members=members,
            online=online,
            requires_password=bool(net.master_password_hash),
            password_hint=net.master_password_hint,
        )


class EnrollRequest(BaseModel):
    network_slug: str = Field(min_length=1, max_length=64)
    hostname: str = Field(min_length=1, max_length=128)
    device_os: str = Field(default="", max_length=32)
    device_arch: str = Field(default="", max_length=16)
    device_id: str = Field(default="", max_length=64)
    protocol: str = Field(default="wireguard", max_length=32)
    token: str | None = Field(default=None, max_length=128)
    # Мастер-пароль сети — основной способ присоединения (аналог пароля сети Radmin VPN).
    master_password: str | None = Field(default=None, max_length=128)
    requested_ip: str | None = Field(default=None, max_length=32)
    email: str | None = Field(default=None, max_length=254)
    os_version: str = Field(default="", max_length=64)
    platform: str = Field(default="desktop", max_length=16)  # desktop | android

    @field_validator("protocol")
    @classmethod
    def _proto(cls, v: str) -> str:
        allowed = set(ALL_PROTOCOLS)
        if v not in allowed:
            raise ValueError(f"Неизвестный протокол: {v}")
        return v


class HeartbeatRequest(BaseModel):
    member_id: int
    rx_bytes: int = 0
    tx_bytes: int = 0
    endpoint: str = Field(default="", max_length=64)
    protocol: str = Field(default="wireguard", max_length=32)
    version: str = Field(default="", max_length=32)


class NetworkRequestIn(BaseModel):
    name: str = Field(min_length=2, max_length=64)
    cidr: str = Field(min_length=9, max_length=18)
    description: str = Field(default="", max_length=255)
    email: str = Field(default="", max_length=254)
    hostname: str = Field(default="", max_length=128)


class ConfigRequest(BaseModel):
    member_id: int
    protocol: str | None = None


# --------------------------------------------------------------------------- #
# Публичные маршруты
# --------------------------------------------------------------------------- #
@router.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "cslvpn", "version": settings.client_version}


@router.get("/networks", response_model=list[NetworkOut])
def list_networks(db: Session = Depends(get_db)) -> list[NetworkOut]:
    """Список сетей для выпадающего меню установщика (аналог списка сетей Radmin VPN)."""
    out: list[NetworkOut] = []
    for net in enum_networks(db, only_active=True, include_hidden=False):
        protocols = [lst.protocol for lst in net.listeners if lst.enabled]
        out.append(NetworkOut.from_model(net, protocols, member_count(db, net), members_online(db, net)))
    return out


@router.post("/networks/request", status_code=202)
def request_network(req: NetworkRequestIn, db: Session = Depends(get_db)) -> dict:
    """Заявка на создание новой сети из установщика («Добавить новую сеть»).

    Сеть не создаётся автоматически: администратор одобряет заявку в панели,
    после чего она появляется в выпадающем списке и выдаётся код приглашения.
    """
    from . import ipam

    try:
        ipam.validate_network_cidr(req.cidr)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    for existing in db.scalars(select(Network)):
        if ipam.overlaps(existing.cidr, req.cidr):
            raise HTTPException(409, f"Подсеть пересекается с существующей сетью «{existing.name}»")
    dup = db.scalar(
        select(NetworkRequest).where(NetworkRequest.name == req.name,
                                     NetworkRequest.status == "pending")
    )
    if dup:
        raise HTTPException(409, "Заявка с таким названием уже ожидает рассмотрения")
    item = NetworkRequest(
        name=req.name,
        cidr=req.cidr,
        description=req.description,
        email=req.email,
        device_hostname=req.hostname,
    )
    db.add(item)
    from .service import audit

    audit(db, actor=req.email or req.hostname or "client", action="network.request",
          target=req.name, details=f"cidr={req.cidr}", source="api")
    db.commit()
    return {
        "request_id": item.id,
        "status": "pending",
        "message": "Заявка отправлена администратору. Сеть появится в списке после одобрения.",
    }


@router.post("/enroll")
def enroll(req: EnrollRequest, db: Session = Depends(get_db)) -> dict:
    """Регистрация устройства. Токен не обязателен, если сеть открыта."""
    net = network_by_slug(db, req.network_slug)
    if not net or not net.is_active:
        raise HTTPException(404, "Сеть не найдена")

    tok = None
    token_ok = False
    if req.token:
        tok = db.scalar(select(EnrollmentToken).where(EnrollmentToken.token == req.token))
        if not tok or tok.network_id != net.id:
            raise HTTPException(403, "Код приглашения недействителен для этой сети")
        ok, reason = token_valid(tok)
        if not ok:
            raise HTTPException(403, reason)
        token_ok = True

    allowed_pw, reason = check_master_password(net, req.master_password or "", token_ok=token_ok)
    if not allowed_pw:
        raise HTTPException(
            403,
            reason if token_ok else f"{reason} (укажите master_password или код приглашения)",
        )
    if net.is_hidden and not token_ok and not allowed_pw:
        raise HTTPException(403, "Сеть доступна только по приглашению или мастер-паролю")

    # идемпотентность: то же устройство в той же сети обновляет запись
    existing = None
    if req.device_id:
        existing = db.scalar(
            select(Member).where(Member.network_id == net.id, Member.device_id == req.device_id)
        )
    if existing:
        existing.hostname = req.hostname
        existing.status = "online"
        existing.last_seen_at = utcnow()
        db.commit()
        member = existing
        secrets_out = {}  # ключи уже выданы ранее; перевыпуск — через панель
    else:
        user = None
        if req.email:
            user = db.scalar(select(User).where(User.email == req.email))
            if not user:
                user = User(email=req.email, display_name=req.hostname)
                db.add(user)
                db.commit()
        member, secrets_out = create_member(
            db,
            network=net,
            hostname=req.hostname,
            device_os=req.device_os,
            device_arch=req.device_arch,
            device_id=req.device_id,
            protocol=req.protocol,
            requested_ip=req.requested_ip,
            user=user,
            admin="agent",
        )
        if tok:
            if True:
                tok.uses += 1
                tok.used_at = utcnow()
                tok.used_by_member_id = member.id
                db.commit()

    bundle = client_bundle(db, member, secrets_out, protocol=req.protocol)
    agent_token = _agent_token(member)
    response = {
        "member_id": member.id,
        "network": {"slug": net.slug, "name": net.name, "cidr": net.cidr},
        "vpn_ip": member.vpn_ip,
        "gateway": net.gateway,
        "dns": net.dns_servers,
        "agent_token": agent_token,
        "configs": bundle["configs"],
        "active_protocol": bundle["active"],
        "protocol_info": _protocol_info(db, net, bundle["configs"]),
        "speedtest_url": _speedtest_url(db, net),
    }
    if req.platform == "android":
        response["android"] = android_provisioning(db, member)
    return response


def _server_vpn_ip(db: Session, net: Network) -> str:
    """Адрес сервера внутри туннеля, по которому доступна панель.

    WireGuard поднимает на шлюзе подсети свой интерфейс. Если его нет, адрес
    зависит от стека: у SoftEther панель видна через шлюз TAP-моста хаба, у
    нативного L2TP — по адресу PPP-сервера.
    """
    has_wg = db.scalar(
        select(Listener.id).where(
            Listener.network_id == net.id,
            Listener.protocol == "wireguard",
            Listener.enabled.is_(True),
        )
    )
    return net.gateway


def _speedtest_url(db: Session, net: Network) -> str:
    """Базовый URL панели внутри туннеля — для теста скорости до сервера."""
    return f"http://{_server_vpn_ip(db, net)}:{settings.panel_port}"


def _member_online(member: Member, now: datetime) -> bool:
    """Онлайн = статус online и heartbeat не старше двух интервалов.

    Статус «online» сам по себе не гарантирует присутствие: WireGuard-участник
    остаётся online после последнего heartbeat, пока его никто не сбросит.
    """
    if member.status != "online" or member.last_seen_at is None:
        return False
    return (now - member.last_seen_at).total_seconds() <= settings.heartbeat_online_seconds * 2


def _protocol_info(db: Session, net, configs: dict) -> dict:
    """Реальные порты протоколов этой сети (а не значения «по умолчанию»).

    Важно для клиента: у каждой сети свой порт WireGuard (51820 + id). Если
    отдавать константы из ALL_PROTOCOLS, клиент подключится не туда.
    """
    ports = {
        lst.protocol: lst.port
        for lst in db.scalars(select(Listener).where(Listener.network_id == net.id))
    }
    info: dict[str, dict] = {}
    for name in configs:
        # Профиль выхода — тот же транспорт и порт, что у сетевого WireGuard.
        base = "wireguard" if name == "wireguard-exit" else name
        meta = ALL_PROTOCOLS.get(base, {})
        label = ("WireGuard · выход в интернет через узел" if name == "wireguard-exit"
                 else PROTOCOL_LABELS.get(base, base))
        info[name] = {
            "label": label,
            "transport": meta.get("transport", ""),
            "port": ports.get(base) or meta.get("port"),
            # подсеть сети нужна клиенту для маршрутов (только связанность,
            # интернет через VPN не идёт — 0.0.0.0/0 не добавляется)
            "network_cidr": net.cidr,
        }
    return info


def _agent_token(member: Member) -> str:
    from .security import make_api_token

    return make_api_token(f"member:{member.id}", scope="agent", ttl=7 * 24 * 3600)


def _member_from_subject(db: Session, subject: str) -> Member:
    try:
        member_id = int(subject.split(":", 1)[1])
    except (IndexError, ValueError):
        raise HTTPException(401, "Некорректный токен")
    member = db.get(Member, member_id)
    if not member:
        raise HTTPException(404, "Устройство не найдено")
    if member.is_blocked:
        raise HTTPException(403, "Устройство заблокировано администратором")
    if member.is_expired:
        raise HTTPException(403, "Срок действия доступа истёк")
    return member


@router.post("/heartbeat")
def heartbeat(
    req: HeartbeatRequest, subject: str = Depends(client_agent_auth), db: Session = Depends(get_db)
) -> dict:
    member = _member_from_subject(db, subject)
    if member.id != req.member_id:
        raise HTTPException(403, "Токен не соответствует устройству")
    member.status = "online"
    member.last_seen_at = utcnow()
    member.last_handshake_at = utcnow()
    member.rx_bytes, member.tx_bytes = req.rx_bytes, req.tx_bytes
    member.last_endpoint = req.endpoint
    if req.protocol:
        member.protocol = req.protocol
    db.commit()
    return {"ok": True, "server_time": utcnow().isoformat(), "vpn_ip": member.vpn_ip}


@router.get("/me")
def me(subject: str = Depends(client_agent_auth), db: Session = Depends(get_db)) -> dict:
    member = _member_from_subject(db, subject)
    net = member.network
    return {
        "member_id": member.id,
        "hostname": member.hostname,
        "vpn_ip": member.vpn_ip,
        "network": {"slug": net.slug, "name": net.name, "cidr": net.cidr, "dns": net.dns_servers},
        "protocol": member.protocol,
        "status": member.status,
        "expires_at": member.expires_at.isoformat() if member.expires_at else None,
        "speedtest_url": _speedtest_url(db, net),
    }


@router.get("/peers")
def peers(subject: str = Depends(client_agent_auth), db: Session = Depends(get_db)) -> dict:
    """Участники сети устройства — список как в Radmin VPN (имя, адрес, онлайн).

    Видны только участники своей сети. «Онлайн» считается по свежести heartbeat,
    а не по флагу status: WireGuard-участник остаётся online после отключения,
    пока его никто не сбросил.
    """
    member = _member_from_subject(db, subject)
    net = member.network
    now = utcnow()
    items = [
        {
            "member_id": m.id,
            "hostname": m.hostname,
            "vpn_ip": m.vpn_ip,
            "online": _member_online(m, now),
            "is_self": m.id == member.id,
            "blocked": m.is_blocked,
            "os": m.device_os,
            "protocol": m.protocol,
            "last_seen_at": m.last_seen_at.isoformat() if m.last_seen_at else None,
            "rx_bytes": m.rx_bytes,
            "tx_bytes": m.tx_bytes,
        }
        for m in db.scalars(
            select(Member).where(Member.network_id == net.id).order_by(Member.hostname)
        )
    ]
    return {
        "network": {"slug": net.slug, "name": net.name, "cidr": net.cidr},
        "self": member.id,
        "server_time": now.isoformat(),
        "online_window_seconds": settings.heartbeat_online_seconds * 2,
        "peers": items,
    }


# Один запрос — не больше 64 МБ: тест скорости идёт несколько секунд, а не
# «скачай всё, что можно».
SPEEDTEST_MAX_BYTES = 64 * 1024 * 1024
_SPEEDTEST_CHUNK = os.urandom(64 * 1024)


@router.get("/speedtest/down")
def speedtest_down(
    size: int = Query(default=4 * 1024 * 1024, ge=1, le=SPEEDTEST_MAX_BYTES),
    subject: str = Depends(client_agent_auth),
    db: Session = Depends(get_db),
):
    """Поток случайных байт: клиент замеряет скорость до сервера внутри туннеля."""
    _member_from_subject(db, subject)

    def stream():
        left = size
        while left > 0:
            n = min(len(_SPEEDTEST_CHUNK), left)
            yield _SPEEDTEST_CHUNK[:n]
            left -= n

    return StreamingResponse(
        stream(),
        media_type="application/octet-stream",
        headers={"Content-Length": str(size), "Cache-Control": "no-store"},
    )


@router.post("/speedtest/up")
async def speedtest_up(
    request: Request,
    subject: str = Depends(client_agent_auth),
    db: Session = Depends(get_db),
) -> dict:
    """Принимает поток байт от клиента и отвечает, сколько принято и за какое время."""
    _member_from_subject(db, subject)
    started = time.perf_counter()
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > SPEEDTEST_MAX_BYTES * 4:
            raise HTTPException(413, "Слишком большой объём")
    return {"bytes": total, "seconds": round(time.perf_counter() - started, 6)}


@router.get("/client-version")
def client_version() -> dict:
    """Актуальная версия клиента из каталога выгрузки (публично, без токена).

    Клиент сравнивает со своей версией и предлагает обновление; ссылки на
    установщики — постоянные /download/latest/<тип>.
    """
    artifacts = latest_artifacts(settings.downloads_dir)
    versions = [a.version for a in artifacts.values() if a.version]
    version = ".".join(str(n) for n in max(versions)) if versions else settings.client_version
    return {
        "version": version,
        "downloads": {
            kind: {"version": a.version_text or version, "url": f"{LATEST_PREFIX}/{kind}",
                   "bytes": a.size}
            for kind, a in artifacts.items()
        },
    }


# Журналы клиентов: до 1 МБ за раз, храним последние 10 файлов на устройство.
LOG_UPLOAD_MAX_BYTES = 1024 * 1024
LOG_KEEP_PER_MEMBER = 10


def _member_log_dir(member_id: int) -> str:
    import os as _os

    return _os.path.join(str(settings.data_dir), "client-logs", str(member_id))


@router.post("/logs")
async def upload_log(
    request: Request,
    reason: str = Query(default="manual", max_length=16),
    subject: str = Depends(client_agent_auth),
    db: Session = Depends(get_db),
) -> dict:
    """Принимает журнал клиента (текст) и сохраняет для диагностики админом."""
    member = _member_from_subject(db, subject)
    import re as _re

    reason = _re.sub(r"[^a-z0-9_-]", "", reason.lower()) or "manual"
    body = await request.body()
    if not body:
        raise HTTPException(422, "Пустой журнал")
    if len(body) > LOG_UPLOAD_MAX_BYTES:
        raise HTTPException(413, f"Журнал больше {LOG_UPLOAD_MAX_BYTES // 1024} КБ — пришлите хвост")
    directory = _member_log_dir(member.id)
    os.makedirs(directory, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"{stamp}_{reason}.log"
    path = os.path.join(directory, name)
    header = (
        f"# CSL-VPN client log · member={member.id} host={member.hostname} "
        f"ip={member.vpn_ip} · reason={reason} · received={stamp}\n"
    ).encode()
    with open(path, "wb") as fh:
        fh.write(header + body)
    # ротация: оставляем последние LOG_KEEP_PER_MEMBER файлов
    files = sorted(
        (f for f in os.listdir(directory) if f.endswith(".log")),
        key=lambda f: os.path.getmtime(os.path.join(directory, f)),
    )
    for old_name in files[:-LOG_KEEP_PER_MEMBER]:
        try:
            os.remove(os.path.join(directory, old_name))
        except OSError:
            pass
    return {"ok": True, "stored_bytes": len(body), "file": name}


@router.get("/android/provisioning")
def android_provisioning_summary(
    subject: str = Depends(client_agent_auth), db: Session = Depends(get_db)
) -> dict:
    """Данные для Android-мастера: параметры всех протоколов и QR для WireGuard.

    Android-клиент вызывает после enroll/heartbeat; отдаём то, что реально поддерживает
    официальное приложение WireGuard и системный VPN Android (L2TP/IPsec PSK, SSTP).
    """
    member = _member_from_subject(db, subject)
    return android_provisioning(db, member)


class ExitNodeOut(BaseModel):
    """Узел выхода в интернет, доступный этому устройству."""

    slug: str
    name: str
    host: str
    port: int
    dns: str
    description: str


@router.get("/exit-nodes", response_model=list[ExitNodeOut])
def exit_nodes(subject: str = Depends(client_agent_auth), db: Session = Depends(get_db)) -> list[ExitNodeOut]:
    """Каталог узлов выхода: клиент рисует их в контекстном меню правой кнопки."""
    _member_from_subject(db, subject)  # проверка токена устройства
    nodes = db.scalars(select(ExitNode).where(ExitNode.enabled.is_(True)).order_by(ExitNode.id))
    host = server_endpoint()
    out: list[ExitNodeOut] = []
    for node in nodes:
        out.append(
            ExitNodeOut(
                slug=node.name,
                name=node.name,
                host=node.public_host or host,
                port=node.port,
                dns=node.dns_servers,
                description=node.description,
            )
        )
    if not out:
        # Узел выхода по умолчанию — сам сервер: функция работает «из коробки»,
        # без предварительной записи в панели. Порт — порт сети устройства.
        member = _member_from_subject(db, subject)
        port = next((l.port for l in member.network.listeners
                     if l.protocol == "wireguard" and l.enabled), None)
        out.append(
            ExitNodeOut(
                slug="server",
                name=f"{host} (сервер)",
                host=host,
                port=port or settings.wg_base_port,
                dns=member.network.dns_servers,
                description="Основной узел: весь трафик уходит через сервер CSL-VPN",
            )
        )
    return out


@router.post("/config")
def config(
    req: ConfigRequest, subject: str = Depends(client_agent_auth), db: Session = Depends(get_db)
) -> dict:
    member = _member_from_subject(db, subject)
    if member.id != req.member_id:
        raise HTTPException(403, "Токен не соответствует устройству")
    if req.protocol:
        member.protocol = req.protocol
        db.commit()
    bundle = client_bundle(db, member, {}, protocol=req.protocol)
    return bundle


# --------------------------------------------------------------------------- #
# Админский API (Bearer)
# --------------------------------------------------------------------------- #
admin_router = APIRouter(prefix="/api/admin")


def _admin_bearer(request: Request) -> str:
    token = request.headers.get("authorization", "")
    if not token.lower().startswith("bearer "):
        raise HTTPException(401, "Требуется Bearer-токен администратора")
    subject = verify_api_token(token[7:].strip(), scope="admin")
    if not subject:
        raise HTTPException(401, "Недействительный токен")
    return subject


@admin_router.get("/overview")
def overview(request: Request, db: Session = Depends(get_db)) -> dict:
    _admin_bearer(request)
    total_members = db.scalar(select(func.count(Member.id))) or 0
    online = db.scalar(select(func.count(Member.id)).where(Member.status == "online")) or 0
    nets = list(db.scalars(select(Network)))
    return {
        "networks": len(nets),
        "members": total_members,
        "online": online,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "items": [
            {"slug": n.slug, "name": n.name, "cidr": n.cidr,
             "members": member_count(db, n), "online": members_online(db, n)}
            for n in nets
        ],
    }


@admin_router.get("/members")
def admin_members(request: Request, network: str | None = None, db: Session = Depends(get_db)) -> list[dict]:
    _admin_bearer(request)
    stmt = select(Member).order_by(Member.hostname)
    if network:
        net = network_by_slug(db, network)
        if not net:
            raise HTTPException(404, "Сеть не найдена")
        stmt = stmt.where(Member.network_id == net.id)
    return [
        {
            "id": m.id,
            "hostname": m.hostname,
            "vpn_ip": m.vpn_ip,
            "network": m.network.slug,
            "os": m.device_os,
            "status": m.status,
            "protocol": m.protocol,
            "last_seen_at": m.last_seen_at.isoformat() if m.last_seen_at else None,
            "rx": m.rx_bytes,
            "tx": m.tx_bytes,
        }
        for m in db.scalars(stmt)
    ]
