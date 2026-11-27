from app.schemas.common import StrictModel


class DashboardSummary(StrictModel):
    totals: dict[str, int]
    open_critical: int
    open_high: int
    resolved: int
    severity: dict[str, int]
    recent_scans: list[dict[str, object]]
    projects: list[dict[str, object]]
    events: list[dict[str, object]]
