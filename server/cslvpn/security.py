"""Аутентификация: подписанные cookie-сессии и Bearer-токены API."""
from __future__ import annotations

import hmac
import time

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .crypto import sign_payload, verify_payload
from .db import get_db
from .models import AdminUser


def make_session(username: str) -> str:
    payload = f"{username}|{int(time.time())}"
    return sign_payload(settings.secret_key, payload)


def read_session(token: str | None) -> str | None:
    if not token:
        return None
    payload = verify_payload(settings.secret_key, token)
    if not payload:
        return None
    try:
        username, issued = payload.rsplit("|", 1)
        if time.time() - int(issued) > settings.session_ttl:
            return None
    except ValueError:
        return None
    return username


# --------------------------------------------------------------------------- #
# Токены для API (клиентские агенты и интеграции)
# --------------------------------------------------------------------------- #
def make_api_token(subject: str, ttl: int | None = None, scope: str = "api") -> str:
    exp = int(time.time()) + (ttl or settings.access_token_ttl)
    return sign_payload(settings.secret_key, f"{subject}|{scope}|{exp}")


def verify_api_token(token: str, scope: str = "api") -> str | None:
    payload = verify_payload(settings.secret_key, token)
    if not payload:
        return None
    try:
        subject, token_scope, exp = payload.rsplit("|", 2)
    except ValueError:
        return None
    if token_scope != scope or int(exp) < time.time():
        return None
    return subject


def bearer_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return None


# --------------------------------------------------------------------------- #
# FastAPI-зависимости
# --------------------------------------------------------------------------- #
def current_admin(request: Request, db: Session = Depends(get_db)) -> AdminUser:
    username = read_session(request.cookies.get(settings.session_cookie))
    user = db.scalar(select(AdminUser).where(AdminUser.username == username)) if username else None
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_303_SEE_OTHER, headers={"Location": "/login"})
    return user


def require_admin(request: Request, db: Session = Depends(get_db)) -> AdminUser:
    admin = current_admin(request, db)
    if not admin.can_write:
        raise HTTPException(status_code=403, detail="Недостаточно прав")
    return admin


def require_superadmin(request: Request, db: Session = Depends(get_db)) -> AdminUser:
    admin = current_admin(request, db)
    if not admin.is_admin:
        raise HTTPException(status_code=403, detail="Требуются права администратора")
    return admin


def client_agent_auth(request: Request) -> str:
    """Проверяет Bearer-токен клиентского агента, возвращает subject."""
    token = bearer_token(request)
    subject = verify_api_token(token or "", scope="agent")
    if not subject:
        raise HTTPException(status_code=401, detail="Недействительный токен клиента")
    return subject


def csrf_ok(request: Request, form_token: str | None) -> bool:
    """Простая защита форм: токен в форме должен совпасть с cookie."""
    cookie = request.cookies.get("cslvpn_csrf", "")
    return bool(cookie and form_token and hmac.compare_digest(cookie, form_token))
