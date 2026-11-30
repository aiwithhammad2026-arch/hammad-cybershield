from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Project


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


async def create_project(
    db: AsyncSession,
    *,
    owner_id: str,
    name: str,
    domain: str,
    verification_token: str,
) -> Project:
    project = Project(
        owner_id=owner_id,
        name=name,
        domain=domain,
        verification_token=verification_token,
    )
    db.add(project)
    await db.flush()
    return project


async def get_project_by_id_owner(
    db: AsyncSession, *, project_id: str, owner_id: str
) -> Project | None:
    result = await db.execute(
        select(Project).where(Project.id == project_id, Project.owner_id == owner_id)
    )
    return result.scalar_one_or_none()


async def get_project_by_owner_domain(
    db: AsyncSession, *, owner_id: str, domain: str
) -> Project | None:
    result = await db.execute(
        select(Project).where(Project.owner_id == owner_id, Project.domain == domain)
    )
    return result.scalar_one_or_none()


async def list_projects(
    db: AsyncSession,
    *,
    owner_id: str,
    q: str | None,
    verified: bool | None,
    sort: str | None,
    page: int,
    page_size: int,
) -> tuple[list[Project], int]:
    stmt = select(Project).where(Project.owner_id == owner_id)
    count_stmt = select(func.count()).select_from(Project).where(Project.owner_id == owner_id)

    if q:
        escaped = f"%{_escape_like(q.strip().lower())}%"
        like_expr = func.lower(Project.name).like(escaped, escape="\\") | func.lower(
            Project.domain
        ).like(escaped, escape="\\")
        stmt = stmt.where(like_expr)
        count_stmt = count_stmt.where(like_expr)
    if verified is True:
        stmt = stmt.where(Project.verified_at.is_not(None))
        count_stmt = count_stmt.where(Project.verified_at.is_not(None))
    elif verified is False:
        stmt = stmt.where(Project.verified_at.is_(None))
        count_stmt = count_stmt.where(Project.verified_at.is_(None))

    sort_map = {
        "created_at": Project.created_at.asc(),
        "-created_at": Project.created_at.desc(),
        "name": Project.name.asc(),
        "-name": Project.name.desc(),
        "domain": Project.domain.asc(),
        "-domain": Project.domain.desc(),
    }
    stmt = stmt.order_by(sort_map.get(sort or "-created_at", Project.created_at.desc()))

    total = int((await db.execute(count_stmt)).scalar_one())
    offset = (page - 1) * page_size
    result = await db.execute(stmt.offset(offset).limit(page_size))
    rows = list(result.scalars().all())
    return rows, total


async def delete_project(db: AsyncSession, project: Project) -> None:
    await db.delete(project)
    await db.flush()
