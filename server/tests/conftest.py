import os
import sys
import tempfile
from pathlib import Path

# Изолированный каталог данных до импорта cslvpn
_TMP = tempfile.mkdtemp(prefix="cslvpn-tests-")
os.environ.setdefault("CSLVPN_DATA", _TMP)
os.environ.setdefault("CSLVPN_DEMO", "0")
os.environ.setdefault("CSLVPN_SECRET", "test-secret-key")
os.environ.setdefault("CSLVPN_ADMIN_USER", "admin")
os.environ.setdefault("CSLVPN_ADMIN_PASSWORD", "Admin!2345")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from cslvpn.db import SessionLocal, init_db  # noqa: E402
from cslvpn.main import app  # noqa: E402
from cslvpn.models import AdminUser  # noqa: E402
from cslvpn.service import bootstrap  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _db():
    init_db()
    with SessionLocal() as db:
        bootstrap(db)
    yield


@pytest.fixture()
def client():
    with TestClient(app) as cl:
        yield cl


@pytest.fixture()
def admin_client(client):
    client.get("/login")
    resp = client.post("/login", data={"username": "admin", "password": "Admin!2345"})
    assert resp.status_code in (200, 303)
    return client


@pytest.fixture()
def csrf(admin_client):
    return admin_client.cookies.get("cslvpn_csrf")


@pytest.fixture()
def db():
    with SessionLocal() as session:
        yield session


@pytest.fixture()
def native_stack():
    """Переключает стек L2TP на нативный (xl2tpd + strongSwan) на время теста."""
    from cslvpn.config import settings

    old = settings.l2tp_stack
    object.__setattr__(settings, "l2tp_stack", "native")
    yield
    object.__setattr__(settings, "l2tp_stack", old)


@pytest.fixture()
def admin_user(db):
    from sqlalchemy import select

    return db.scalar(select(AdminUser).where(AdminUser.username == "admin"))
