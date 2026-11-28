from collections.abc import AsyncGenerator
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import get_settings

_engine: AsyncEngine | None = None
_session_local: async_sessionmaker[AsyncSession] | None = None
_engine_url: str | None = None


def set_sqlite_pragmas(dbapi_connection: Any, _: object = None) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA busy_timeout=5000")
    cursor.close()


def get_engine() -> AsyncEngine:
    global _engine, _session_local, _engine_url
    settings = get_settings()
    url = settings.resolved_database_url
    if _engine is None or _engine_url != url:
        _engine = create_async_engine(url, future=True)
        event.listen(_engine.sync_engine, "connect", set_sqlite_pragmas)
        _session_local = async_sessionmaker(_engine, expire_on_commit=False, class_=AsyncSession)
        _engine_url = url
    return _engine


def get_session_local() -> async_sessionmaker[AsyncSession]:
    get_engine()
    assert _session_local is not None
    return _session_local


async def reset_db() -> None:
    global _engine, _session_local, _engine_url
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_local = None
    _engine_url = None


async def get_db() -> AsyncGenerator[AsyncSession]:
    session_local = get_session_local()
    async with session_local() as session:
        yield session
