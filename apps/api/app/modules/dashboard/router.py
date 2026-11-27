from fastapi import APIRouter, Request, Response

from app.core.errors import not_implemented_response
from app.schemas.common import ErrorResponse
from app.schemas.dashboard import DashboardSummary

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get(
    "/summary",
    response_model=DashboardSummary,
    responses={501: {"model": ErrorResponse}},
)
async def get_dashboard_summary(request: Request) -> Response:
    return not_implemented_response(request)
