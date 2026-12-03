"""Точка входа сервера CSL-VPN."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import api, admin
from .config import settings
from .db import SessionLocal, init_db
from .service import bootstrap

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

@app.middleware("http")
async def ensure_csrf_cookie(request, call_next):
    """Гарантирует наличие CSRF-cookie для всех HTML-форм панели."""
    response = await call_next(request)
    if not request.cookies.get("cslvpn_csrf") and "text/html" in response.headers.get("content-type", ""):
        from .crypto import safe_token

        response.set_cookie("cslvpn_csrf", safe_token(16), httponly=True, samesite="lax",
                            secure=settings.cookie_secure_for(request))
    return response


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
        "protocols": ["wireguard", "softether-sstp", "softether-l2tp", "softether-openvpn", "softether-udp"],
    }
