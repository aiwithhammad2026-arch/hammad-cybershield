from __future__ import annotations

import asyncio
import logging

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.session import get_engine, get_session_local
from app.modules.scans import repository

logger = logging.getLogger(__name__)

POLL_INTERVAL_SECONDS = 1.0
HEARTBEAT_INTERVAL_SECONDS = 10.0
MAX_CONCURRENT_SCANS = 2


async def _mark_project_deleted(db: AsyncSession, scan_id: str) -> None:
    await repository.finalize_scan_if_running(
        db,
        scan_id=scan_id,
        status="failed",
        progress=100,
        error_code="PROJECT_DELETED",
    )


async def execute_scan(scan_id: str, session_local: async_sessionmaker[AsyncSession]) -> None:
    """Execute a claimed scan. Stage 6.1 skeleton: no checks yet."""
    async with session_local() as db:
        scan = await repository.get_scan_by_id(db, scan_id)
        if scan is None:
            return
        if scan.cancel_requested:
            await repository.finalize_scan_if_running(
                db, scan_id=scan_id, status="cancelled", progress=scan.progress
            )
            await db.commit()
            return
        if not await repository.project_exists(db, scan.project_id):
            await _mark_project_deleted(db, scan_id)
            await db.commit()
            return
        # Stage 6.3 will add re-verification and checks here.
        # For now, keep scan running briefly as a no-op placeholder is not desired;
        # mark as failed with explicit code until scanner is implemented.
        await repository.finalize_scan_if_running(
            db,
            scan_id=scan_id,
            status="failed",
            progress=100,
            error_code="SCAN_NOT_IMPLEMENTED",
        )
        await db.commit()


async def _heartbeat_loop(
    scan_id: str, session_local: async_sessionmaker[AsyncSession], stop: asyncio.Event
) -> None:
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=HEARTBEAT_INTERVAL_SECONDS)
        except TimeoutError:
            pass
        if stop.is_set():
            break
        async with session_local() as db:
            await repository.heartbeat_scan(db, scan_id)
            await db.commit()


async def _run_one(scan_id: str, session_local: async_sessionmaker[AsyncSession]) -> None:
    stop = asyncio.Event()
    hb = asyncio.create_task(_heartbeat_loop(scan_id, session_local, stop))
    try:
        await execute_scan(scan_id, session_local)
    finally:
        stop.set()
        await hb


async def recover_stale_scans(session_local: async_sessionmaker[AsyncSession]) -> int:
    async with session_local() as db:
        count = await repository.mark_stale_running_scans_failed(db)
        if count:
            await db.commit()
        else:
            await db.rollback()
        return count


async def worker_loop(*, once: bool = False, poll_interval: float = POLL_INTERVAL_SECONDS) -> None:
    get_engine()  # ensure engine initialized
    session_local = get_session_local()
    await recover_stale_scans(session_local)
    active: set[asyncio.Task[None]] = set()

    while True:
        # reap finished tasks
        done = {t for t in active if t.done()}
        for t in done:
            active.discard(t)
            try:
                t.result()
            except Exception:
                logger.exception("scan task failed")

        # recover stale scans periodically
        await recover_stale_scans(session_local)

        # fill available slots by claiming
        while len(active) < MAX_CONCURRENT_SCANS:
            async with session_local() as db:
                scan_id = await repository.claim_next_scan(db)
                if scan_id:
                    await db.commit()
                else:
                    await db.rollback()
            if not scan_id:
                break
            task = asyncio.create_task(_run_one(scan_id, session_local))
            active.add(task)

        if once and not active:
            return

        if active:
            # wait briefly for any task completion or poll interval
            done, _ = await asyncio.wait(
                active, timeout=poll_interval, return_when=asyncio.FIRST_COMPLETED
            )
            for t in done:
                active.discard(t)
                try:
                    t.result()
                except Exception:
                    logger.exception("scan task failed")
        else:
            if once:
                return
            await asyncio.sleep(poll_interval)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(worker_loop())


if __name__ == "__main__":
    main()
