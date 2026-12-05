from app.schemas.common import StrictModel


class DashboardTotals(StrictModel):
    projects: int
    scans: int
    findings: int  # open findings


class DashboardSeverity(StrictModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class DashboardRecentScan(StrictModel):
    id: str
    project_id: str
    project_name: str
    status: str
    created_at: str
    finished_at: str | None = None
    findings_count: int = 0


class DashboardProjectSummary(StrictModel):
    id: str
    name: str
    domain: str
    open_findings: int = 0
    last_scan_status: str | None = None
    last_scan_at: str | None = None


class DashboardEvent(StrictModel):
    type: str  # finding_status_change | scan_completed
    at: str
    message: str
    project_id: str | None = None
    finding_id: str | None = None
    scan_id: str | None = None


class DashboardTrendPoint(StrictModel):
    scan_id: str
    project_id: str
    project_name: str
    finished_at: str
    findings_seen: int


class DashboardSummary(StrictModel):
    totals: DashboardTotals
    open_critical: int
    open_high: int
    resolved: int
    severity: DashboardSeverity
    recent_scans: list[DashboardRecentScan]
    projects: list[DashboardProjectSummary]
    events: list[DashboardEvent]
    trend: list[DashboardTrendPoint]
