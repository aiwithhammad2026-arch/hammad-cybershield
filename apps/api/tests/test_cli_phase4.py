from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def test_cli_reset_link_prints_one_time_link(tmp_path: Path) -> None:
    db_file = tmp_path / "cli.db"
    env = os.environ.copy()
    env["APP_ENV"] = "test"
    env["APP_URL"] = "http://localhost:5173"
    env["ALLOWED_HOSTS"] = "localhost,127.0.0.1,testserver"
    env["SECRET_KEY"] = "test-secret-key"
    env["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_file.as_posix()}"

    # Initialize DB and create user via python inline
    init_code = r"""
import asyncio
from app.core.config import get_settings
from app.db.base import Base
from app.db.session import get_engine, get_session_local, reset_db
from app.modules.auth import repository
from app.core.passwords import hash_password_sync
from app.modules.auth.repository import utc_now_iso
async def main():
    get_settings.cache_clear()
    await reset_db()
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_local = get_session_local()
    async with session_local() as db:
        await repository.create_user(db, email='cli@example.com', name='CLI', password_hash=hash_password_sync('long-enough-password-1'), terms_accepted_at=utc_now_iso())
        await db.commit()
    await reset_db()
asyncio.run(main())
"""
    r = subprocess.run(
        [sys.executable, "-c", init_code],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr

    cmd = [sys.executable, "-m", "app.cli", "reset-link", "--email", "cli@example.com"]
    r = subprocess.run(
        cmd, cwd=Path(__file__).resolve().parents[1], env=env, capture_output=True, text=True
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert "One-time password reset link" in r.stdout
    assert "http://localhost:5173/reset-password?token=" in r.stdout
