from fastapi import HTTPException, Query
from pydantic import Field

from app.schemas.common import StrictModel


class PaginationParams(StrictModel):
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)
    sort: str | None = None
    q: str | None = None


def pagination_params(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    sort: str | None = Query(None),
    q: str | None = Query(None),
) -> PaginationParams:
    return PaginationParams(page=page, page_size=page_size, sort=sort, q=q)


def validate_sort(sort: str | None, allowed: set[str]) -> str | None:
    if sort is None:
        return None
    if sort not in allowed:
        raise HTTPException(
            status_code=422,
            detail={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Validation failed.",
                    "fields": {"sort": ["Invalid sort value."]},
                }
            },
        )
    return sort
