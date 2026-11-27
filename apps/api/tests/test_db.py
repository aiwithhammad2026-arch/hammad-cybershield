from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.db.session import set_sqlite_pragmas


@pytest.mark.asyncio
async def test_sqlite_pragmas_are_set(tmp_path: Path) -> None:
    db_file = tmp_path / "test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}", future=True)
    # Reuse the same event listener used by the app.
    from sqlalchemy import event

    event.listen(engine.sync_engine, "connect", set_sqlite_pragmas)

    async with engine.connect() as conn:
        foreign_keys = int((await conn.execute(text("PRAGMA foreign_keys"))).scalar_one())
        journal_mode = str((await conn.execute(text("PRAGMA journal_mode"))).scalar_one())
        busy_timeout = int((await conn.execute(text("PRAGMA busy_timeout"))).scalar_one())

    await engine.dispose()

    assert foreign_keys == 1
    assert journal_mode.lower() == "wal"
    assert busy_timeout == 5000
