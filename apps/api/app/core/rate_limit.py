from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import RateLimit


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    retry_after: int
    remaining: int
    count: int


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _window_start(now: datetime, window_seconds: int) -> datetime:
    epoch = int(now.timestamp())
    start = epoch - (epoch % window_seconds)
    return datetime.fromtimestamp(start, tz=UTC)


def _retry_after(now: datetime, window_seconds: int) -> int:
    start = _window_start(now, window_seconds)
    end = start + timedelta(seconds=window_seconds)
    seconds = int((end - now).total_seconds())
    return max(1, seconds)


async def hit_rate_limit(
    db: AsyncSession,
    *,
    key: str,
    limit: int,
    window_seconds: int,
    now: datetime | None = None,
) -> RateLimitResult:
    current = now or _utc_now()
    window = _window_start(current, window_seconds).isoformat().replace("+00:00", "Z")
    # Atomic increment for SQLite.
    stmt = text(
        """
        INSERT INTO rate_limits (key, window_start, count)
        VALUES (:key, :window_start, 1)
        ON CONFLICT(key, window_start)
        DO UPDATE SET count = count + 1
        RETURNING count
        """
    )
    result = await db.execute(stmt, {"key": key, "window_start": window})
    count = int(result.scalar_one())
    if count == 1:
        await cleanup_rate_limits(db)
    retry_after = _retry_after(current, window_seconds)
    remaining = max(0, limit - count)
    return RateLimitResult(
        allowed=count <= limit,
        retry_after=retry_after,
        remaining=remaining,
        count=count,
    )


async def get_rate_limit(
    db: AsyncSession, *, key: str, limit: int, window_seconds: int, now: datetime | None = None
) -> RateLimitResult:
    current = now or _utc_now()
    window = _window_start(current, window_seconds).isoformat().replace("+00:00", "Z")
    row = await db.get(RateLimit, {"key": key, "window_start": window})
    retry_after = _retry_after(current, window_seconds)
    count = row.count if row else 0
    return RateLimitResult(
        allowed=count < limit,
        retry_after=retry_after,
        remaining=max(0, limit - count),
        count=count,
    )


async def clear_rate_limit(db: AsyncSession, *, key: str) -> None:
    await db.execute(delete(RateLimit).where(RateLimit.key == key))


async def cleanup_rate_limits(db: AsyncSession, *, older_than_seconds: int = 86400) -> None:
    cutoff = (_utc_now() - timedelta(seconds=older_than_seconds)).isoformat().replace("+00:00", "Z")
    await db.execute(delete(RateLimit).where(RateLimit.window_start < cutoff))
