from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import error_response, get_request_id
from app.db.session import get_db
from app.modules.auth.service import AuthError
from app.modules.dashboard import service
from app.schemas.common import ErrorResponse
from app.schemas.dashboard import DashboardSummary

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get(
    "/summary",
    response_model=DashboardSummary,
    responses={401: {"model": ErrorResponse}},
)
async def get_dashboard_summary(
    request: Request, db: AsyncSession = Depends(get_db)
) -> DashboardSummary | Response:
    try:
        data = await service.get_dashboard_summary(db, request=request)
        return DashboardSummary.model_validate(data)
    except AuthError as exc:
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )
