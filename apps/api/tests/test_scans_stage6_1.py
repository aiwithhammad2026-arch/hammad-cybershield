from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Project, User
from app.db.session import get_engine, get_session_local, reset_db
from app.modules.scans import repository
from app.modules.scans.worker import execute_scan, recover_stale_scans


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _old_iso(seconds_ago: int) -> str:
    return (datetime.now(UTC) - timedelta(seconds=seconds_ago)).isoformat().replace("+00:00", "Z")


async def _seed_user_project(db: AsyncSession, *, verified: bool = True) -> tuple[User, Project]:
    user = User(
        id="u1",
        email="u1@example.com",
        name="User",
        password_hash="x",
        terms_accepted_at=_utc_now(),
        created_at=_utc_now(),
    )
    db.add(user)
    await db.flush()
    project = Project(
        id="p1",
        owner_id="u1",
        name="Proj",
        domain="example.com",
        verification_token="tok",
        created_at=_utc_now(),
        verified_at=_utc_now() if verified else None,
    )
    db.add(project)
    await db.commit()
    return user, project


@pytest.mark.asyncio
async def test_migration_0004_upgrade_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "mig.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("ALLOWED_HOSTS", "testserver,localhost,127.0.0.1")
    monkeypatch.setenv("APP_URL", "http://testserver")
    from app.core.config import get_settings

    get_settings.cache_clear()
    await reset_db()

    cfg = Config("alembic.ini")
    cfg.set_main_option("script_location", "migrations")
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "0004_phase6_scanner")

    engine = get_engine()
    async with engine.begin() as conn:
        rows = await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
        names = {r[0] for r in rows.fetchall()}
    assert {"scans", "scan_checks", "findings", "finding_occurrences"}.issubset(names)

    command.downgrade(cfg, "0003_phase5_projects")
    async with engine.begin() as conn:
        rows = await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
        names = {r[0] for r in rows.fetchall()}
    assert "scans" not in names
    assert "scan_checks" not in names
    assert "findings" not in names
    assert "finding_occurrences" not in names

    await reset_db()
    get_settings.cache_clear()


@pytest.mark.asyncio
async def test_claim_respects_two_running_limit() -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await _seed_user_project(db)
        now = _utc_now()
        # two running scans on different projects + one queued scan
        for i in (2, 3):
            await db.execute(
                text(
                    """
                    INSERT INTO projects (id, owner_id, name, domain, verification_token, created_at, verified_at)
                    VALUES (:id, 'u1', :name, :domain, :tok, :now, :now)
                    """
                ),
                {
                    "id": f"p{i}",
                    "name": f"Proj{i}",
                    "domain": f"p{i}.example.com",
                    "tok": f"tok{i}",
                    "now": now,
                },
            )
        for i, (pid, status) in enumerate([("p1", "running"), ("p2", "running"), ("p3", "queued")]):
            await db.execute(
                text(
                    """
                    INSERT INTO scans (id, project_id, path, status, progress, cancel_requested, authorized_at, created_at, heartbeat_at)
                    VALUES (:id, :pid, '/', :status, 0, 0, :now, :now, :now)
                    """
                ),
                {"id": f"s{i}", "pid": pid, "status": status, "now": now},
            )
        await db.commit()

        claimed = await repository.claim_next_scan(db)
        await db.commit()
        assert claimed is None


@pytest.mark.asyncio
async def test_claim_is_atomic_and_claims_when_slot_free() -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await _seed_user_project(db)
        now = _utc_now()
        await db.execute(
            text(
                """
                INSERT INTO scans (id, project_id, path, status, progress, cancel_requested, authorized_at, created_at)
                VALUES ('q1', 'p1', '/', 'queued', 0, 0, :now, :now)
                """
            ),
            {"now": now},
        )
        await db.commit()
        claimed = await repository.claim_next_scan(db)
        await db.commit()
        assert claimed == "q1"
        row = (await db.execute(text("SELECT status FROM scans WHERE id='q1'"))).first()
        assert row is not None and row[0] == "running"


@pytest.mark.asyncio
async def test_stale_heartbeat_marks_running_failed() -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await _seed_user_project(db)
        old = _old_iso(600)
        now = _utc_now()
        await db.execute(
            text(
                """
                INSERT INTO scans (id, project_id, path, status, progress, cancel_requested, authorized_at, created_at, started_at, heartbeat_at)
                VALUES ('s1', 'p1', '/', 'running', 10, 0, :now, :old, :old, :old)
                """
            ),
            {"now": now, "old": old},
        )
        await db.commit()

    async with session_local() as db:
        count = await recover_stale_scans(session_local)
        assert count == 1

    async with session_local() as db:
        row = (
            await db.execute(
                text("SELECT status, error_code, finished_at FROM scans WHERE id='s1'")
            )
        ).first()
        assert row is not None
        assert row[0] == "failed"
        assert row[1] == "WORKER_TIMEOUT"
        assert row[2] is not None


@pytest.mark.asyncio
async def test_cancel_queued_scan_becomes_cancelled_at_once() -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await _seed_user_project(db)
        now = _utc_now()
        await db.execute(
            text(
                """
                INSERT INTO scans (id, project_id, path, status, progress, cancel_requested, authorized_at, created_at)
                VALUES ('s1', 'p1', '/', 'queued', 0, 0, :now, :now)
                """
            ),
            {"now": now},
        )
        await db.commit()
        scan = await repository.cancel_scan_if_queued(db, scan_id="s1", owner_id="u1")
        await db.commit()
        assert scan is not None
        assert scan.status == "cancelled"
        assert scan.finished_at is not None
        assert scan.cancel_requested == 1


@pytest.mark.asyncio
async def test_final_write_only_when_running() -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await _seed_user_project(db)
        now = _utc_now()
        await db.execute(
            text(
                """
                INSERT INTO scans (id, project_id, path, status, progress, cancel_requested, authorized_at, created_at, finished_at)
                VALUES ('s1', 'p1', '/', 'cancelled', 20, 1, :now, :now, :now)
                """
            ),
            {"now": now},
        )
        await db.commit()
        ok = await repository.finalize_scan_if_running(
            db, scan_id="s1", status="completed", progress=100
        )
        await db.commit()
        assert ok is False
        row = (await db.execute(text("SELECT status, progress FROM scans WHERE id='s1'"))).first()
        assert row == ("cancelled", 20)


@pytest.mark.asyncio
async def test_project_deleted_mid_scan_is_handled() -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await _seed_user_project(db, verified=True)
        now = _utc_now()
        await db.execute(
            text(
                """
                INSERT INTO scans (id, project_id, path, status, progress, cancel_requested, authorized_at, created_at, started_at, heartbeat_at)
                VALUES ('s1', 'p1', '/', 'running', 0, 0, :now, :now, :now, :now)
                """
            ),
            {"now": now},
        )
        # deleting the project cascades to scans by schema
        await db.execute(text("DELETE FROM projects WHERE id='p1'"))
        await db.commit()

    # should not raise; scan row is gone due to cascade
    await execute_scan("s1", session_local)

    async with session_local() as db:
        row = (await db.execute(text("SELECT id FROM scans WHERE id='s1'"))).first()
        assert row is None
