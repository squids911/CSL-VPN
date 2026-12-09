"""Точка входа сервера CSL-VPN."""
from __future__ import annotations

import ipaddress
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import Headers
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import api, admin
from .config import settings
from .db import SessionLocal, init_db
from .service import bootstrap, default_protocols

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("cslvpn")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    with SessionLocal() as db:
        bootstrap(db)
    log.info("CSL-VPN сервер запущен: домен=%s режим_wg=%s режим_se=%s",
             settings.domain, settings.wg_mode, settings.softether_mode)
    yield


app = FastAPI(
    title="CSL-VPN",
    description="Мультипротокольный VPN-сервер (WireGuard + SoftEther) с админ-панелью",
    version=settings.client_version,
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url=None,
)

# Host-заголовок: за Nginx Proxy Manager запросы приходят с внешним доменом, а
# напрямую с узла — по IP/имени. Ограничение включается явным списком.
if settings.trusted_hosts.strip() not in {"", "*"}:
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=[h.strip() for h in settings.trusted_hosts.split(",") if h.strip()],
    )

# Клиентские агенты обращаются к API с любых узлов; для админки оставлен только same-origin.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# --------------------------------------------------------------------------- #
# Доступ к панели управления — только с разрешённых подсетей
# --------------------------------------------------------------------------- #
def _parse_nets(raw: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            # A typo must not silently turn a configured allowlist into an
            # empty (disabled) one. Fail startup rather than open the panel.
            raise ValueError("invalid configured network list") from None
    if raw.strip() and not nets:
        raise ValueError("invalid configured network list")
    return nets


# Both lists are read at startup. An empty admin list disables the allowlist;
# an empty proxy list trusts no forwarding headers.
ADMIN_ALLOWED_NETS = _parse_nets(settings.admin_allowed_nets)
TRUSTED_PROXY_NETS = _parse_nets(settings.trusted_proxy_nets)


def _trusted_proxy(peer: str) -> bool:
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(address in network for network in TRUSTED_PROXY_NETS)


class TrustedProxyHeadersMiddleware:
    """Honor a single proxy's appended headers only from configured peers.

    The service must use --no-proxy-headers so `scope['client']` is the socket
    peer, not a value already rewritten by uvicorn. The trusted reverse proxy
    must append the actual client as the rightmost X-Forwarded-For element.
    """
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        client = scope.get('client')
        if scope['type'] != 'http' or not client or not _trusted_proxy(client[0]):
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        forwarded = headers.getlist('x-forwarded-for')
        forwarded_proto = headers.getlist('x-forwarded-proto')
        scope = dict(scope)
        # A missing/ambiguous/invalid client address from a trusted proxy must
        # not fall back to the proxy address, which may itself be allowlisted.
        scope['client'] = None
        if len(forwarded) == 1:
            last = forwarded[0].split(',')[-1].strip()
            try:
                scope['client'] = (str(ipaddress.ip_address(last)), 0)
            except ValueError:
                pass
        if len(forwarded_proto) == 1:
            scheme = forwarded_proto[0].strip().lower()
            if scheme in ('http', 'https'):
                scope['scheme'] = scheme
        await self.app(scope, receive, send)

# Маршруты, которые должны оставаться доступными клиентам откуда угодно:
# клиентский API, статика, страница установки и скачивание файлов.
PUBLIC_PREFIXES = ("/static/", "/api/v1/", "/download/")
PUBLIC_PATHS = {"/install"}


def _is_public_path(path: str) -> bool:
    return path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIXES)


def _client_ip(request) -> str:
    """Effective client after the trusted proxy middleware, never raw XFF."""
    return request.client.host if request.client else ""


def _ip_allowed(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in net for net in ADMIN_ALLOWED_NETS)


@app.middleware("http")
async def admin_ip_allowlist(request, call_next):
    """Панель управления и /api/admin — только с подсетей из белого списка."""
    if ADMIN_ALLOWED_NETS and not _is_public_path(request.url.path):
        ip = _client_ip(request)
        if not _ip_allowed(ip):
            log.warning("панель: доступ запрещён для %s (%s %s)",
                        ip or "неизвестный адрес", request.method, request.url.path)
            return PlainTextResponse("Forbidden", status_code=403)
    return await call_next(request)


@app.middleware("http")
async def ensure_csrf_cookie(request, call_next):
    """Гарантирует наличие CSRF-cookie для всех HTML-форм панели."""
    response = await call_next(request)
    if not request.cookies.get("cslvpn_csrf") and "text/html" in response.headers.get("content-type", ""):
        from .crypto import safe_token

        response.set_cookie("cslvpn_csrf", safe_token(16), httponly=True, samesite="lax",
                            secure=settings.cookie_secure_for(request))
    return response


# Installed last so this outermost middleware runs before allowlist and CSRF.
app.add_middleware(TrustedProxyHeadersMiddleware)

app.mount("/static", StaticFiles(directory=str(settings.base_dir / "static")), name="static")
app.include_router(api.router)
app.include_router(api.admin_router)
app.include_router(admin.web)


@app.get("/api/v1/version")
def version() -> dict:
    return {
        "name": "CSL-VPN",
        "version": settings.client_version,
        "domain": settings.domain,
        "protocols": default_protocols(),
        "l2tp_stack": settings.l2tp_stack,
    }
