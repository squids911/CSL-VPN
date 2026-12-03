"""Подключение к БД и базовые утилиты."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, TypeDecorator, create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Session

from .config import settings


class Base(DeclarativeBase):
    pass


settings.prepare()

_connect_args = {}
if settings.resolved_db_url.startswith("sqlite"):
    _connect_args["check_same_thread"] = False

engine = create_engine(
    settings.resolved_db_url,
    future=True,
    pool_pre_ping=True,
    connect_args=_connect_args,
)

if settings.resolved_db_url.startswith("sqlite"):

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - sqlite only
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, class_=Session)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    from . import models  # noqa: F401  (регистрация метаданных)

    Base.metadata.create_all(bind=engine)
    _migrate()


# Минимальные миграции для существующих установок (SQLite/PostgreSQL).
# Полноценный Alembic не нужен: изменения аддитивные и проверяются по схеме.
_ADDITIVE_COLUMNS = {
    "networks": {"allow_internet": "BOOLEAN DEFAULT 0"},
}


def _migrate() -> None:
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for table, columns in _ADDITIVE_COLUMNS.items():
            if table not in tables:
                continue
            existing = {c["name"] for c in inspector.get_columns(table)}
            for name, ddl in columns.items():
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))

    # Решение заказчика: VPN нужен только для связанности внутри подсетей.
    # Установки, созданные с прежним значением по умолчанию (full-tunnel),
    # переводим в режим «только сеть», NAT больше не настраивается.
    with engine.begin() as conn:
        if "networks" in tables:
            conn.execute(text("UPDATE networks SET allow_internet = 0 WHERE allow_internet <> 0"))


class UTCDateTime(TypeDecorator):
    """DateTime, который всегда возвращает aware-UTC (SQLite хранит naive)."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        if dialect.name == "sqlite":
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
