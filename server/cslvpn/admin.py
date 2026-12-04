"""Админский веб-интерфейс CSL-VPN (Jinja2 + формы, без JS-сборки)."""
from __future__ import annotations

import csv
import io
import secrets
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .config import settings
from .crypto import hash_password, safe_token, verify_password
from .db import get_db
from .downloads import KIND_ORDER, KIND_TITLES, LATEST_PREFIX, latest as latest_artifacts, resolve as resolve_artifact
from .models import (
    AdminUser,
    AuditEvent,
    EnrollmentToken,
    Listener,
    Member,
    Network,
    NetworkRequest,
    User,
    utcnow,
)
from .protocols import ALL_PROTOCOLS, NATIVE_PROTOCOLS, PROTOCOL_LABELS, SOFTETHER_PROTOCOLS
from .security import (
    current_admin,
    make_api_token,
    make_session,
    read_session,
    require_admin,
    require_superadmin,
)
from .service import (
    allocate_member_ip,
    audit,
    client_bundle,
    create_enrollment_token,
    create_member,
    create_network,
    enum_networks,
    member_count,
    members_online,
    network_by_slug,
    android_provisioning,
    render_network_server_config,
    server_keys,
    set_master_password,
    softether_enabled,
    token_valid,
    unsupported_protocols,
)
from . import ipam

BASE = settings.base_dir
templates = Jinja2Templates(directory=str(BASE / "templates"))
templates.env.globals.update(
    protocol_labels=PROTOCOL_LABELS,
    all_protocols=ALL_PROTOCOLS,
    # Протоколы, доступные при текущем стеке L2TP (нативный L2TP и SoftEther-L2TP
    # одновременно работать не могут — общий UDP 500/4500)
    active_protocols={k: v for k, v in ALL_PROTOCOLS.items() if k not in unsupported_protocols()},
    domain=settings.domain,
    client_version=settings.client_version,
    softether_protocols=SOFTETHER_PROTOCOLS,
    l2tp_stack=settings.l2tp_stack,
    now=utcnow,
)

web = APIRouter()


# --------------------------------------------------------------------------- #
# Вспомогательные функции
# --------------------------------------------------------------------------- #
def human_bytes(n: int | None) -> str:
    n = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} ПБ"


def human_delta(dt) -> str:
    if not dt:
        return "—"
    delta = utcnow() - dt
    seconds = int(delta.total_seconds())
    if seconds < 0:
        return "в будущем"
    if seconds < 60:
        return f"{seconds} с назад"
    if seconds < 3600:
        return f"{seconds // 60} мин назад"
    if seconds < 86400:
        return f"{seconds // 3600} ч назад"
    return f"{seconds // 86400} дн назад"


def _net_member_count(net) -> int:
    from .db import SessionLocal
    from .service import member_count as _mc

    with SessionLocal() as db:
        return _mc(db, net)


def _net_online_count(net) -> int:
    from .db import SessionLocal
    from .service import members_online as _mo

    with SessionLocal() as db:
        return _mo(db, net)


templates.env.globals.update(member_count=_net_member_count, members_online=_net_online_count)
templates.env.filters["bytes"] = human_bytes
templates.env.filters["ago"] = human_delta


def _ctx(request: Request, admin: AdminUser, page: str, **extra) -> dict:
    base = {
        "request": request,
        "admin": admin,
        "page": page,
        "csrf": request.cookies.get("cslvpn_csrf", ""),
        "flash": request.query_params.get("ok") or "",
        "error": request.query_params.get("err") or "",
    }
    base.update(extra)
    return base


def _check_csrf(request: Request, token: str) -> None:
    cookie = request.cookies.get("cslvpn_csrf", "")
    if not cookie or cookie != token:
        raise HTTPException(400, "Ошибка проверки формы (CSRF). Обновите страницу.")


def _redirect(url: str, msg: str | None = None, err: str | None = None) -> RedirectResponse:
    sep = "&" if "?" in url else "?"
    if msg:
        url = f"{url}{sep}ok={quote(msg)}"
    elif err:
        url = f"{url}{sep}err={quote(err)}"
    resp = RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)
    return resp


# --------------------------------------------------------------------------- #
# Аутентификация
# --------------------------------------------------------------------------- #
@web.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: Session = Depends(get_db)):
    username = read_session(request.cookies.get(settings.session_cookie))
    if username:
        return RedirectResponse("/", status_code=303)
    resp = templates.TemplateResponse(
        request, "login.html", {"error": "", "domain": settings.domain}
    )
    if not request.cookies.get("cslvpn_csrf"):
        
        resp.set_cookie("cslvpn_csrf", safe_token(16), httponly=True, samesite="lax",
                        secure=settings.cookie_secure_for(request))
    return resp


@web.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    user = db.scalar(select(AdminUser).where(AdminUser.username == username.strip()))
    ok = bool(user and user.is_active and verify_password(password, user.password_hash))
    if not ok:
        audit(db, actor=username, action="auth.failed", target="admin", source="web",
              ip=request.client.host if request.client else "")
        db.commit()
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "Неверный логин или пароль", "domain": settings.domain},
            status_code=401,
        )
    user.last_login_at = utcnow()
    audit(db, actor=user.username, action="auth.login", target="admin", source="web",
          ip=request.client.host if request.client else "")
    db.commit()
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(
        settings.session_cookie,
        make_session(user.username),
        max_age=settings.session_ttl,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure_for(request),
    )
    return resp


@web.post("/logout")
def logout(request: Request):
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(settings.session_cookie)
    return resp


# --------------------------------------------------------------------------- #
# Дашборд
# --------------------------------------------------------------------------- #
@web.get("/", response_class=HTMLResponse)
def dashboard(request: Request, admin: AdminUser = Depends(current_admin), db: Session = Depends(get_db)):
    nets = list(db.scalars(select(Network).order_by(Network.name)))
    total_members = db.scalar(select(func.count(Member.id))) or 0
    online = db.scalar(select(func.count(Member.id)).where(Member.status == "online")) or 0
    blocked = db.scalar(select(func.count(Member.id)).where(Member.status == "blocked")) or 0
    online_members = list(
        db.scalars(
            select(Member).where(Member.status == "online").order_by(Member.last_seen_at.desc()).limit(8)
        )
    )
    events = list(db.scalars(select(AuditEvent).order_by(AuditEvent.at.desc()).limit(12)))
    stats = {
        "requests": db.scalar(select(func.count(NetworkRequest.id)).where(NetworkRequest.status == "pending")) or 0,
        "networks": len(nets),
        "members": total_members,
        "online": online,
        "blocked": blocked,
        "traffic": sum((m.rx_bytes or 0) + (m.tx_bytes or 0) for m in db.scalars(select(Member))),
    }
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        _ctx(request, admin, "dashboard", stats=stats, networks=nets, online_members=online_members,
             events=events),
    )


# --------------------------------------------------------------------------- #
# Сети
# --------------------------------------------------------------------------- #
@web.get("/networks", response_class=HTMLResponse)
def networks_page(request: Request, admin: AdminUser = Depends(current_admin), db: Session = Depends(get_db)):
    nets = list(db.scalars(select(Network).order_by(Network.name)))
    return templates.TemplateResponse(
        request,
        "networks.html",
        _ctx(request, admin, "networks", networks=nets, ipam=ipam),
    )


@web.post("/networks")
def networks_create(
    request: Request,
    name: str = Form(...),
    cidr: str = Form(...),
    description: str = Form(""),
    allow_internet: str = Form(""),
    allow_lan: str = Form(""),
    dns_servers: str = Form("1.1.1.1, 8.8.8.8"),
    split_tunnel_cidrs: str = Form(""),
    is_hidden: str = Form(""),
    master_password: str = Form(""),
    master_password_hint: str = Form(""),
    protocols: list[str] = Form(default=[]),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    try:
        net = create_network(
            db,
            name=name,
            cidr=cidr,
            description=description,
            # Транзит в интернет не предоставляется (поле оставлено для совместимости форм)
            allow_internet=False,
            allow_lan=bool(allow_lan),
            dns_servers=dns_servers or "1.1.1.1",
            split_tunnel_cidrs=split_tunnel_cidrs,
            is_hidden=bool(is_hidden),
            protocols=protocols or None,
            master_password=master_password,
            master_password_hint=master_password_hint,
            admin=admin.username,
        )
    except ValueError as exc:
        return _redirect("/networks", err=str(exc))
    return _redirect(f"/networks/{net.id}", msg="Сеть создана, серверные конфиги сформированы")


@web.get("/networks/{net_id}", response_class=HTMLResponse)
def network_detail(
    net_id: int, request: Request, admin: AdminUser = Depends(current_admin), db: Session = Depends(get_db)
):
    net = db.get(Network, net_id)
    if not net:
        raise HTTPException(404, "Сеть не найдена")
    members = list(
        db.scalars(select(Member).where(Member.network_id == net.id).order_by(Member.hostname))
    )
    tokens = list(
        db.scalars(
            select(EnrollmentToken)
            .where(EnrollmentToken.network_id == net.id)
            .order_by(EnrollmentToken.created_at.desc())
        )
    )
    keys = server_keys(db)
    unsupported = unsupported_protocols()
    return templates.TemplateResponse(
        request,
        "network_detail.html",
        _ctx(
            request, admin, "networks", network=net, members=members, tokens=tokens,
            fixed_port_protocols=FIXED_PORT_PROTOCOLS,
            server_pubkey=keys.public_key,
            # При включённом SoftEther участникам доступна нижняя половина подсети
            capacity=ipam.host_capacity(net.cidr, softether=softether_enabled(net)),
            ipam_used=len(members), wg_port=next(
                (l.port for l in net.listeners if l.protocol == "wireguard"), 0
            ),
            listeners=[l for l in net.listeners if l.protocol not in unsupported],
            inactive_listeners=[l for l in net.listeners if l.protocol in unsupported],
            # В SoftEther PSK общий для узла, в нативном стеке — свой у каждой сети
            l2tp_psk=net.l2tp_psk if settings.native_l2tp else settings.l2tp_psk,
        ),
    )


@web.post("/networks/{net_id}/update")
def network_update(
    net_id: int,
    request: Request,
    name: str = Form(...),
    description: str = Form(""),
    allow_internet: str = Form(""),
    allow_lan: str = Form(""),
    dns_servers: str = Form(""),
    split_tunnel_cidrs: str = Form(""),
    is_hidden: str = Form(""),
    is_active: str = Form(""),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    net = db.get(Network, net_id)
    if not net:
        raise HTTPException(404)
    net.name = name
    net.description = description
    # VPN = только связанность внутри подсети; поле в форме больше не показывается
    net.allow_internet = False
    net.allow_lan = bool(allow_lan)
    net.dns_servers = dns_servers
    net.split_tunnel_cidrs = split_tunnel_cidrs
    net.is_hidden = bool(is_hidden)
    net.is_active = bool(is_active)
    audit(db, actor=admin.username, action="network.update", target=net.name)
    db.commit()
    try:
        render_network_server_config(db, net)
    except Exception as exc:  # noqa: BLE001
        return _redirect(f"/networks/{net_id}", err=f"Настройки сохранены, но конфиг не применён: {exc}")
    return _redirect(f"/networks/{net_id}", msg="Настройки сети сохранены")


@web.post("/networks/{net_id}/delete")
def network_delete(
    net_id: int,
    request: Request,
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_superadmin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    net = db.get(Network, net_id)
    if not net:
        raise HTTPException(404)
    if member_count(db, net):
        return _redirect(f"/networks/{net_id}", err="Сначала удалите устройства сети")
    name = net.name
    db.delete(net)
    audit(db, actor=admin.username, action="network.delete", target=name)
    db.commit()
    return _redirect("/networks", msg=f"Сеть «{name}» удалена")


# Протоколы, у которых порт уникален для каждой сети (остальные слушают один общий
# порт узла: SSTP, OpenVPN/1194, SE-UDP/5555, L2TP/1701 — там порт общий).
PER_NETWORK_PORT_PROTOCOLS = {"wireguard"}

# Порты, привязанные к узлу, а не к сети: SSTP/OpenVPN/SE-UDP/SoftEther-L2TP делят
# общий SSL/UDP-порт, а нативный L2TP работает поверх общего IKE (UDP 500).
FIXED_PORT_PROTOCOLS = set(ALL_PROTOCOLS) - PER_NETWORK_PORT_PROTOCOLS


def all_protocols_transport(protocol: str) -> str:
    return (ALL_PROTOCOLS.get(protocol, {}) or {}).get("transport", "UDP")


@web.post("/networks/{net_id}/listeners")
async def network_listeners(
    net_id: int,
    request: Request,
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Смена портов и включение/выключение протоколов сети.

    Порт SSTP по умолчанию 443 занят HTTPS панели — здесь его можно перевести,
    например, на 4443 (или 992 — стандартный SSTP-порт IANA).
    """
    _check_csrf(request, csrf)
    net = db.get(Network, net_id)
    if not net:
        raise HTTPException(404)
    raw_form = await request.form()
    form: dict[str, str] = {k: str(v) for k, v in raw_form.items() if isinstance(v, str)}
    listeners = list(db.scalars(select(Listener).where(Listener.network_id == net.id)))

    # 1) проверяем введённые порты до изменений
    ports_by_id = {lst.id: lst.port for lst in listeners}
    wanted: dict[int, int] = {}
    for lst in listeners:
        raw = (form.get(f"port_{lst.id}") or "").strip()
        if not raw:
            continue
        if not raw.isdigit() or not 1 <= int(raw) <= 65535:
            return _redirect(f"/networks/{net_id}",
                             err=f"Порт для {lst.protocol} должен быть в диапазоне 1–65535")
        new_port = int(raw)
        # порт может совпадать с другим протоколом, только если это тот же транспорт
        # (например L2TP через SoftEther и нативный L2TP оба слушают 1701/udp —
        # фактически его обрабатывает один обработчик на узле)
        transport = all_protocols_transport(lst.protocol)
        for other in listeners:
            if other.id == lst.id or all_protocols_transport(other.protocol) != transport:
                continue
            other_port = wanted.get(other.id, ports_by_id[other.id])
            if other_port == new_port:
                return _redirect(
                    f"/networks/{net_id}",
                    err=f"Порт {new_port}/{transport} уже занят протоколом "
                        f"«{PROTOCOL_LABELS.get(other.protocol, other.protocol)}»",
                )
        if new_port == 22:
            return _redirect(f"/networks/{net_id}", err="Порт 22 зарезервирован под SSH")
        if lst.protocol in FIXED_PORT_PROTOCOLS and new_port != ports_by_id[lst.id]:
            return _redirect(
                f"/networks/{net_id}",
                err=f"Порт протокола «{PROTOCOL_LABELS.get(lst.protocol, lst.protocol)}» "
                    f"общий для узла и не меняется",
            )
        wanted[lst.id] = new_port
    # Один и тот же порт узла не может обслуживать две сети: сравниваем по
    # транспорту (L2TP-SoftEther и SSE-UDP оба UDP, но порты разные).
    other_ports = {
        (l.port, all_protocols_transport(l.protocol))
        for l in db.scalars(select(Listener).where(Listener.network_id != net.id))
        if l.enabled and l.protocol in PER_NETWORK_PORT_PROTOCOLS
    }
    # Нативный L2TP на узле один (общий IKE UDP/500 + один LNS): включать его
    # одновременно у двух сетей нельзя.
    l2tp_taken = db.scalar(
        select(Listener).where(
            Listener.network_id != net.id,
            Listener.protocol == "l2tp-ipsec",
            Listener.enabled.is_(True),
        )
    ) is not None

    # 2) применяем
    updated = []
    for lst in listeners:
        new_port = wanted.get(lst.id, lst.port)
        if (lst.protocol in PER_NETWORK_PORT_PROTOCOLS
                and (new_port, all_protocols_transport(lst.protocol)) in other_ports):
            return _redirect(f"/networks/{net_id}",
                             err=f"Порт {new_port}/{all_protocols_transport(lst.protocol)} "
                                 f"уже используется другой сетью")
        if new_port != lst.port:
            updated.append(f"{lst.protocol}={new_port}")
            lst.port = new_port
        # Протоколы, недоступные при текущем стеке L2TP, в форму не попадают —
        # тем самым они выключаются при первом же сохранении.
        lst.enabled = bool(form.get(f"enabled_{lst.id}"))
    if not any(lst.enabled for lst in listeners):
        return _redirect(f"/networks/{net_id}", err="Нужно оставить хотя бы один протокол включённым")
    audit(db, actor=admin.username, action="network.listeners", target=net.name,
          details=", ".join(updated) or "без изменений")
    db.commit()
    try:
        render_network_server_config(db, net)
    except Exception as exc:  # noqa: BLE001
        return _redirect(f"/networks/{net_id}", err=f"Сохранено, но конфиг не применён: {exc}")
    msg = "Порты и протоколы обновлены"
    native = next((l for l in listeners if l.protocol == "l2tp-ipsec" and l.enabled), None)
    if not settings.native_l2tp:
        native = None
    if native and l2tp_taken:
        msg += (" · внимание: нативный L2TP уже включён у другой сети — на узле один LNS "
                "(UDP 500/4500/1701), работать будет только один из них")
    return _redirect(f"/networks/{net_id}", msg=msg)


@web.post("/networks/{net_id}/master-password")
def network_master_password(
    net_id: int,
    request: Request,
    password: str = Form(""),
    hint: str = Form(""),
    generate: str = Form(""),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Установка/смена/сброс мастер-пароля сети (единый пароль на присоединение)."""
    _check_csrf(request, csrf)
    net = db.get(Network, net_id)
    if not net:
        raise HTTPException(404)
    if generate:
        password = f"{secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ')}{secrets.choice('23456789')}-" \
                   f"{safe_token(9).upper().replace('-', '').replace('_', '')[:6]}-" \
                   f"{secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ')}{secrets.choice('23456789')}"
    if not password:
        return _redirect(f"/networks/{net_id}", err="Укажите пароль или нажмите «Сгенерировать»")
    set_master_password(db, net, password, hint=hint, admin=admin.username)
    if generate:
        return _redirect(f"/networks/{net_id}", msg=f"Новый мастер-пароль: {password}")
    return _redirect(f"/networks/{net_id}", msg="Мастер-пароль обновлён")


@web.get("/networks/{net_id}/android", response_class=HTMLResponse)
def network_android(
    net_id: int,
    request: Request,
    admin: AdminUser = Depends(current_admin),
    db: Session = Depends(get_db),
):
    """Android-онбординг: выбираем устройство и показываем QR/параметры."""
    net = db.get(Network, net_id)
    if not net:
        raise HTTPException(404)
    members = list(db.scalars(select(Member).where(Member.network_id == net.id).order_by(Member.hostname)))
    return templates.TemplateResponse(
        request, "android.html", _ctx(request, admin, "networks", network=net, members=members, data=None)
    )


@web.get("/networks/{net_id}/android/{member_id}", response_class=HTMLResponse)
def network_android_member(
    net_id: int,
    member_id: int,
    request: Request,
    admin: AdminUser = Depends(current_admin),
    db: Session = Depends(get_db),
):
    net = db.get(Network, net_id)
    member = db.get(Member, member_id)
    if not net or not member or member.network_id != net.id:
        raise HTTPException(404)
    members = list(db.scalars(select(Member).where(Member.network_id == net.id).order_by(Member.hostname)))
    data = android_provisioning(db, member)
    return templates.TemplateResponse(
        request, "android.html", _ctx(request, admin, "networks", network=net, members=members,
                                      member=member, data=data)
    )


@web.get("/networks/{net_id}/android/{member_id}/wireguard.conf")
def network_android_config(
    net_id: int,
    member_id: int,
    admin: AdminUser = Depends(current_admin),
    db: Session = Depends(get_db),
):
    member = db.get(Member, member_id)
    if not member or member.network_id != net_id:
        raise HTTPException(404)
    data = android_provisioning(db, member)
    wg = data.get("protocols", {}).get("wireguard")
    if not wg:
        raise HTTPException(404, "WireGuard не включён в этой сети")
    return Response(
        wg["config"],
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{member.hostname}.conf"'},
    )


@web.get("/networks/{net_id}/server-config", response_class=HTMLResponse)
def network_server_config(
    net_id: int, request: Request, admin: AdminUser = Depends(current_admin), db: Session = Depends(get_db)
):
    net = db.get(Network, net_id)
    if not net:
        raise HTTPException(404)
    configs = render_network_server_config(db, net)
    return templates.TemplateResponse(
        request,
        "config_view.html",
        _ctx(request, admin, "networks", title=f"Серверная конфигурация · {net.name}", configs=configs, net_id=net.id),
    )


@web.get("/networks/{net_id}/server-config/{protocol}.txt")
def network_server_config_download(
    net_id: int, protocol: str, admin: AdminUser = Depends(current_admin), db: Session = Depends(get_db)
):
    net = db.get(Network, net_id)
    if not net:
        raise HTTPException(404)
    configs = render_network_server_config(db, net)
    text = configs.get(protocol)
    if not text:
        raise HTTPException(404, "Конфигурация не найдена")
    return Response(
        text,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{net.slug}-{protocol}.conf"'},
    )


# --------------------------------------------------------------------------- #
# Заявки на новые сети (из установщика клиента)
# --------------------------------------------------------------------------- #
@web.get("/requests", response_class=HTMLResponse)
def requests_page(request: Request, admin: AdminUser = Depends(current_admin), db: Session = Depends(get_db)):
    items = list(
        db.scalars(select(NetworkRequest).order_by(NetworkRequest.status, NetworkRequest.created_at.desc()))
    )
    pending = [i for i in items if i.status == "pending"]
    return templates.TemplateResponse(
        request, "requests.html", _ctx(request, admin, "requests", items=items, pending=pending)
    )


@web.post("/requests/{req_id}/approve")
def request_approve(
    req_id: int,
    request: Request,
    allow_internet: str = Form(""),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    item = db.get(NetworkRequest, req_id)
    if not item or item.status != "pending":
        return _redirect("/requests", err="Заявка не найдена или уже рассмотрена")
    try:
        net = create_network(
            db,
            name=item.name,
            cidr=item.cidr,
            description=item.description,
            allow_internet=False,
            is_hidden=True,
            admin=admin.username,
        )
    except ValueError as exc:
        return _redirect("/requests", err=str(exc))
    item.status = "approved"
    item.reviewed_by = admin.username
    item.network_id = net.id
    tok = create_enrollment_token(db, net, admin_id=admin.id, ttl_days=30, max_uses=5,
                                  note=f"авто для заявки #{item.id}")
    audit(db, actor=admin.username, action="network.request.approve", target=item.name,
          details=f"token={tok.token[:6]}…")
    db.commit()
    return _redirect(f"/networks/{net.id}", msg=f"Сеть одобрена. Код приглашения: {tok.token}")


@web.post("/requests/{req_id}/reject")
def request_reject(
    req_id: int,
    request: Request,
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    item = db.get(NetworkRequest, req_id)
    if not item:
        raise HTTPException(404)
    item.status = "rejected"
    item.reviewed_by = admin.username
    audit(db, actor=admin.username, action="network.request.reject", target=item.name)
    db.commit()
    return _redirect("/requests", msg="Заявка отклонена")


# --------------------------------------------------------------------------- #
# Устройства
# --------------------------------------------------------------------------- #
@web.get("/members", response_class=HTMLResponse)
def members_page(
    request: Request,
    q: str = "",
    network: str = "",
    status_f: str = "",
    admin: AdminUser = Depends(current_admin),
    db: Session = Depends(get_db),
):
    stmt = select(Member).order_by(Member.hostname)
    if q:
        needle = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(Member.hostname.ilike(needle), Member.vpn_ip.ilike(needle), Member.device_id.ilike(needle))
        )
    if network:
        net = network_by_slug(db, network)
        if net:
            stmt = stmt.where(Member.network_id == net.id)
    if status_f:
        stmt = stmt.where(Member.status == status_f)
    members = list(db.scalars(stmt))
    nets = list(db.scalars(select(Network).order_by(Network.name)))
    return templates.TemplateResponse(
        request,
        "members.html",
        _ctx(request, admin, "members", members=members, networks=nets, q=q,
             network_filter=network, status_filter=status_f),
    )


@web.post("/members")
def members_create(
    request: Request,
    network_id: int = Form(...),
    hostname: str = Form(...),
    device_os: str = Form("windows"),
    protocol: str = Form("wireguard"),
    requested_ip: str = Form(""),
    expires_days: int = Form(0),
    notes: str = Form(""),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    net = db.get(Network, network_id)
    if not net:
        return _redirect("/members", err="Сеть не найдена")
    try:
        member, secrets_out = create_member(
            db, network=net, hostname=hostname, device_os=device_os,
            protocol=protocol, requested_ip=requested_ip or None,
            expires_days=expires_days or None, admin=admin.username,
        )
        member.notes = notes
        db.commit()
    except ValueError as exc:
        return _redirect("/members", err=str(exc))
    bundle = client_bundle(db, member, secrets_out, protocol=protocol)
    return templates.TemplateResponse(
        request,
        "member_created.html",
        _ctx(request, admin, "members", member=member, secrets=secrets_out, bundle=bundle),
    )


@web.get("/members/{member_id}", response_class=HTMLResponse)
def member_detail(
    member_id: int, request: Request, admin: AdminUser = Depends(current_admin), db: Session = Depends(get_db)
):
    member = db.get(Member, member_id)
    if not member:
        raise HTTPException(404, "Устройство не найдено")
    bundle = client_bundle(db, member, {}, protocol=member.protocol)
    nets = list(db.scalars(select(Network).order_by(Network.name)))
    return templates.TemplateResponse(
        request,
        "member_detail.html",
        _ctx(request, admin, "members", member=member, bundle=bundle, networks=nets,
             client_logs=_client_logs(member.id),
             sealed_hint="Секреты SoftEther хранятся в зашифрованном виде; перевыпуск — кнопкой ниже."),
    )


def _client_logs_dir(member_id: int) -> Path:
    return Path(settings.data_dir) / "client-logs" / str(member_id)


def _client_logs(member_id: int) -> list[dict]:
    """Журналы, присланные клиентом (кнопка «Отправить журнал» / авто при ошибке)."""
    directory = _client_logs_dir(member_id)
    out: list[dict] = []
    try:
        names = sorted(directory.glob("*.log"), key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        return out
    for path in names[:20]:
        try:
            stat = path.stat()
        except OSError:
            continue
        out.append({"name": path.name, "size": stat.st_size,
                    "mtime": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)})
    return out


@web.get("/members/{member_id}/logs/{filename}", response_class=HTMLResponse)
def member_log_view(
    member_id: int, filename: str, request: Request,
    admin: AdminUser = Depends(current_admin), download: int = 0,
    db: Session = Depends(get_db),
):
    """Просмотр присланного журнала (только админ; ?download=1 — файлом)."""
    member = db.get(Member, member_id)
    if member is None:
        raise HTTPException(404, "Устройство не найдено")
    safe = Path(filename).name
    path = (_client_logs_dir(member_id) / safe).resolve()
    if not str(path).startswith(str(_client_logs_dir(member_id).resolve())) or not path.exists():
        raise HTTPException(404, "Файл не найден")
    raw = path.read_bytes()
    if download:
        return Response(raw, media_type="text/plain; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{safe}"'})
    text = raw.decode("utf-8", errors="replace")
    return templates.TemplateResponse(
        request, "member_log.html",
        _ctx(request, admin, "members", member=member, filename=safe, log_text=text,
             size=len(raw)),
    )


@web.post("/members/{member_id}/status")
def member_status(
    member_id: int,
    request: Request,
    action: str = Form(...),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    member = db.get(Member, member_id)
    if not member:
        raise HTTPException(404)
    if action == "block":
        member.status = "blocked"
    elif action == "unblock":
        member.status = "offline"
    elif action == "reset":
        member.status = "offline"
        member.rx_bytes = member.tx_bytes = 0
    audit(db, actor=admin.username, action=f"member.{action}", target=member.hostname)
    db.commit()
    try:
        render_network_server_config(db, member.network)
    except Exception:  # noqa: BLE001
        pass
    return _redirect(f"/members/{member_id}", msg="Статус устройства обновлён")


@web.post("/members/{member_id}/delete")
def member_delete(
    member_id: int,
    request: Request,
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    member = db.get(Member, member_id)
    if not member:
        raise HTTPException(404)
    net, host = member.network, member.hostname
    db.delete(member)
    audit(db, actor=admin.username, action="member.delete", target=f"{net.name}/{host}")
    db.commit()
    try:
        render_network_server_config(db, net)
    except Exception:  # noqa: BLE001
        pass
    return _redirect(f"/networks/{net.id}", msg=f"Устройство «{host}» удалено")


@web.post("/members/{member_id}/reissue")
def member_reissue(
    member_id: int,
    request: Request,
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Перевыпуск ключей: старые перестают действовать (компрометация, переустановка)."""
    _check_csrf(request, csrf)
    member = db.get(Member, member_id)
    if not member:
        raise HTTPException(404)
    from .crypto import seal, safe_token, wg_generate_keypair, wg_psk

    priv, pub = wg_generate_keypair()
    member.wg_public_key = pub
    member.wg_private_key_enc = seal(settings.secret_key, priv, b"wg-private") if settings.store_client_keys else ""
    member.wg_preshared_key = wg_psk()
    member.se_username = f"u{safe_token(6).lower().replace('-', '')[:8]}"
    se_pass = safe_token(12)
    member.se_password = seal(settings.secret_key, se_pass, b"softether")
    member.status = "offline"
    audit(db, actor=admin.username, action="member.reissue", target=member.hostname)
    db.commit()
    secrets_out = {
        "wg_private_key": priv,
        "wg_public_key": pub,
        "wg_preshared_key": member.wg_preshared_key,
        "se_username": member.se_username,
        "se_password": se_pass,
    }
    bundle = client_bundle(db, member, secrets_out, protocol=member.protocol)
    return templates.TemplateResponse(
        request,
        "member_created.html",
        _ctx(request, admin, "members", member=member, secrets=secrets_out, bundle=bundle,
             reissued=True),
    )


@web.post("/members/{member_id}/update")
def member_update(
    member_id: int,
    request: Request,
    hostname: str = Form(...),
    protocol: str = Form(...),
    expires_at: str = Form(""),
    notes: str = Form(""),
    network_id: int = Form(0),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    member = db.get(Member, member_id)
    if not member:
        raise HTTPException(404)
    member.hostname = hostname
    member.protocol = protocol
    member.notes = notes
    if expires_at:
        from datetime import datetime

        try:
            member.expires_at = datetime.fromisoformat(expires_at).replace(tzinfo=utcnow().tzinfo)
        except ValueError:
            pass
    else:
        member.expires_at = None
    if network_id and network_id != member.network_id:
        new_net = db.get(Network, network_id)
        if new_net:
            try:
                member.vpn_ip = allocate_member_ip(db, new_net)
                member.network_id = new_net.id
            except ValueError as exc:
                return _redirect(f"/members/{member_id}", err=str(exc))
    audit(db, actor=admin.username, action="member.update", target=member.hostname)
    db.commit()
    try:
        render_network_server_config(db, member.network)
    except Exception:  # noqa: BLE001
        pass
    return _redirect(f"/members/{member_id}", msg="Устройство сохранено")


# --------------------------------------------------------------------------- #
# Приглашения / токены
# --------------------------------------------------------------------------- #
@web.get("/tokens", response_class=HTMLResponse)
def tokens_page(request: Request, admin: AdminUser = Depends(current_admin), db: Session = Depends(get_db)):
    nets = list(db.scalars(select(Network).order_by(Network.name)))
    tokens = list(db.scalars(select(EnrollmentToken).order_by(EnrollmentToken.created_at.desc()).limit(100)))
    return templates.TemplateResponse(
        request,
        "tokens.html",
        _ctx(request, admin, "tokens", networks=nets, tokens=tokens, token_valid=token_valid),
    )


@web.post("/tokens")
def tokens_create(
    request: Request,
    network_id: int = Form(...),
    ttl_days: int = Form(30),
    max_uses: int = Form(1),
    note: str = Form(""),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    net = db.get(Network, network_id)
    if not net:
        return _redirect("/tokens", err="Сеть не найдена")
    tok = create_enrollment_token(db, net, admin_id=admin.id, ttl_days=ttl_days,
                                  max_uses=max(1, max_uses), note=note)
    audit(db, actor=admin.username, action="token.create", target=net.name, details=tok.token[:6] + "…")
    db.commit()
    return _redirect("/tokens", msg="Приглашение создано")


@web.post("/tokens/{token_id}/revoke")
def tokens_revoke(
    token_id: int,
    request: Request,
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    tok = db.get(EnrollmentToken, token_id)
    if not tok:
        raise HTTPException(404)
    tok.uses = tok.max_uses
    audit(db, actor=admin.username, action="token.revoke", target=str(tok.id))
    db.commit()
    return _redirect("/tokens", msg="Приглашение отозвано")


# --------------------------------------------------------------------------- #
# Журнал
# --------------------------------------------------------------------------- #
@web.get("/audit", response_class=HTMLResponse)
def audit_page(
    request: Request,
    source: str = "",
    q: str = "",
    admin: AdminUser = Depends(current_admin),
    db: Session = Depends(get_db),
):
    stmt = select(AuditEvent).order_by(AuditEvent.at.desc()).limit(500)
    if source:
        stmt = stmt.where(AuditEvent.source == source)
    if q:
        needle = f"%{q}%"
        stmt = stmt.where(or_(AuditEvent.actor.ilike(needle), AuditEvent.action.ilike(needle),
                              AuditEvent.target.ilike(needle)))
    events = list(db.scalars(stmt))
    return templates.TemplateResponse(
        request, "audit.html", _ctx(request, admin, "audit", events=events, source=source, q=q)
    )


@web.get("/audit.csv")
def audit_csv(admin: AdminUser = Depends(current_admin), db: Session = Depends(get_db)):
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    writer.writerow(["время", "источник", "актор", "действие", "объект", "детали", "ip"])
    for ev in db.scalars(select(AuditEvent).order_by(AuditEvent.at.desc()).limit(5000)):
        writer.writerow([ev.at.isoformat(), ev.source, ev.actor, ev.action, ev.target, ev.details, ev.ip])
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="cslvpn-audit.csv"'},
    )


# --------------------------------------------------------------------------- #
# Настройки
# --------------------------------------------------------------------------- #
@web.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, admin: AdminUser = Depends(current_admin), db: Session = Depends(get_db)):
    admins = list(db.scalars(select(AdminUser).order_by(AdminUser.username)))
    keys = server_keys(db)
    api_token = make_api_token(admin.username, ttl=12 * 3600, scope="admin")
    return templates.TemplateResponse(
        request,
        "settings.html",
        _ctx(request, admin, "settings", admins=admins, server_pubkey=keys.public_key,
             api_token=api_token, settings=settings),
    )


@web.post("/settings/password")
def settings_change_own_password(
    request: Request,
    current_password: str = Form(""),
    new_password: str = Form(""),
    new_password2: str = Form(""),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_superadmin),
    db: Session = Depends(get_db),
):
    """Смена собственного пароля. Логин не прерывается: сессия подписана отдельно."""
    _check_csrf(request, csrf)
    if not verify_password(current_password, admin.password_hash):
        return _redirect("/settings", err="Текущий пароль указан неверно")
    if len(new_password) < settings.password_min_length:
        return _redirect("/settings", err=f"Новый пароль должен быть не короче {settings.password_min_length} символов")
    if new_password != new_password2:
        return _redirect("/settings", err="Пароли не совпадают")
    if new_password == current_password:
        return _redirect("/settings", err="Новый пароль совпадает с текущим")
    admin.password_hash = hash_password(new_password)
    audit(db, actor=admin.username, action="admin.password", target=admin.username,
          details="самостоятельно", source="web")
    db.commit()
    return _redirect("/settings", msg="Пароль изменён")


@web.post("/settings/admins/{admin_id}/password")
def settings_reset_admin_password(
    admin_id: int,
    request: Request,
    new_password: str = Form(""),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_superadmin),
    db: Session = Depends(get_db),
):
    """Сброс пароля другому администратору (только роль admin)."""
    _check_csrf(request, csrf)
    target = db.get(AdminUser, admin_id)
    if not target:
        raise HTTPException(404)
    if len(new_password) < settings.password_min_length:
        return _redirect("/settings", err=f"Пароль должен быть не короче {settings.password_min_length} символов")
    target.password_hash = hash_password(new_password)
    audit(db, actor=admin.username, action="admin.password.reset", target=target.username)
    db.commit()
    return _redirect("/settings", msg=f"Пароль «{target.username}» изменён")


@web.post("/settings/admins")
def settings_admin_create(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    role: str = Form("operator"),
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_superadmin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    if role not in {"admin", "operator", "readonly"}:
        return _redirect("/settings", err="Неизвестная роль")
    if db.scalar(select(AdminUser).where(AdminUser.username == username.strip())):
        return _redirect("/settings", err="Пользователь уже существует")
    if len(password) < settings.password_min_length:
        return _redirect("/settings", err=f"Пароль должен быть не короче {settings.password_min_length} символов")
    db.add(AdminUser(username=username.strip(), password_hash=hash_password(password), role=role))
    audit(db, actor=admin.username, action="admin.create", target=username, details=f"role={role}")
    db.commit()
    return _redirect("/settings", msg="Администратор добавлен")


@web.post("/settings/admins/{admin_id}/toggle")
def settings_admin_toggle(
    admin_id: int,
    request: Request,
    csrf: str = Form(""),
    admin: AdminUser = Depends(require_superadmin),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    target = db.get(AdminUser, admin_id)
    if not target:
        raise HTTPException(404)
    if target.id == admin.id:
        return _redirect("/settings", err="Нельзя отключить самого себя")
    target.is_active = not target.is_active
    audit(db, actor=admin.username, action="admin.toggle", target=target.username,
          details="active" if target.is_active else "disabled")
    db.commit()
    return _redirect("/settings", msg="Статус администратора изменён")


# --------------------------------------------------------------------------- #
# Загрузка клиента
# --------------------------------------------------------------------------- #
@web.get("/install", response_class=HTMLResponse)
def install_page(request: Request):
    """Публичная страница установки клиента (без авторизации).

    Кнопки скачивания — постоянные ссылки /download/latest/<тип>; рядом
    показываем версию самого свежего файла из каталога выгрузки.
    """
    artifacts = latest_artifacts(settings.downloads_dir)
    # версия для подвала: самая свежая из выложенных сборок, иначе — из настроек
    versions = [a.version for a in artifacts.values() if a.version]
    client_version = settings.client_version
    if versions:
        client_version = ".".join(str(n) for n in max(versions))
    return templates.TemplateResponse(
        request, "install.html", {"request": request, "domain": settings.domain,
                                  "client_version": client_version,
                                  "artifacts": artifacts, "latest_prefix": LATEST_PREFIX}
    )


@web.get("/download", response_class=HTMLResponse)
def download_page(request: Request, admin: AdminUser = Depends(current_admin)):
    files = []
    for p in sorted(settings.downloads_dir.glob("*")):
        if p.is_file() and not p.name.startswith("."):
            files.append({"name": p.name, "size": p.stat().st_size})
    current = latest_artifacts(settings.downloads_dir)
    latest_names = {a.name for a in current.values()}
    rows = [{"kind": kind, "title": KIND_TITLES[kind], "artifact": current.get(kind)}
            for kind in KIND_ORDER]
    return templates.TemplateResponse(
        request, "download.html", _ctx(request, admin, "download", files=files,
                                       domain=settings.domain,
                                       latest_rows=rows, latest_names=latest_names,
                                       latest_prefix=LATEST_PREFIX)
    )


@web.get("/download/latest/{kind}")
def download_latest(kind: str):
    """Постоянная ссылка на актуальную сборку: редирект на новейший файл типа.

    Публичный маршрут (префикс /download/ в PUBLIC_PREFIXES): ссылку можно
    давать пользователям и в скрипты — при обновлении версии она не меняется.
    """
    artifact = resolve_artifact(settings.downloads_dir, kind)
    if artifact is None:
        if kind not in KIND_TITLES:
            raise HTTPException(404, "Неизвестный тип сборки")
        raise HTTPException(404, "Сборка этого типа ещё не выложена")
    return RedirectResponse(f"/download/{artifact.name}", status_code=302)


@web.get("/download/{filename}")
def download_file(filename: str):
    path = (settings.downloads_dir / Path(filename).name).resolve()
    if not str(path).startswith(str(settings.downloads_dir)) or not path.exists():
        raise HTTPException(404)
    return Response(
        path.read_bytes(),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{path.name}"'},
    )
