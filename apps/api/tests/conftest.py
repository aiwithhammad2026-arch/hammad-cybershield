import asyncio
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.db import models  # noqa: F401
from app.db.base import Base
from app.db.session import get_engine, reset_db


@pytest.fixture(autouse=True)
def clear_settings_cache(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    db_file = tmp_path / "test.db"
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("ALLOWED_HOSTS", "testserver,localhost,127.0.0.1")
    monkeypatch.setenv("APP_URL", "http://testserver")
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    get_settings.cache_clear()
    asyncio.run(reset_db())

    async def _init_db() -> None:
        engine = get_engine()
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_init_db())
    yield
    asyncio.run(reset_db())
    get_settings.cache_clear()


@pytest.fixture()
def app_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> TestClient:
    db_file = tmp_path / "app.db"
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("APP_URL", "http://testserver")
    monkeypatch.setenv("ALLOWED_HOSTS", "testserver,localhost,127.0.0.1")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    get_settings.cache_clear()
    asyncio.run(reset_db())

    from app.main import create_app

    app = create_app()

    async def _init_db() -> None:
        engine = get_engine()
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_init_db())
    return TestClient(app, headers={"Origin": "http://testserver"})


@pytest.fixture()
def client(app_client: TestClient) -> TestClient:
    return app_client
