from __future__ import annotations

# mypy: disable-error-code="no-untyped-def,no-untyped-call"
import asyncio
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import event, text

from app.core.config import get_settings
from app.db.session import get_engine, get_session_local


def _register_and_login(
    client: TestClient,
    *,
    email: str,
    name: str = "User",
    password: str = "long-enough-password-123",
) -> tuple[dict[str, Any], str]:
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "name": name, "password": password, "accept_terms": True},
    )
    if reg.status_code == 201:
        s = client.get("/api/v1/auth/session")
        assert s.status_code == 200
        body = s.json()
        return body["user"], body["csrf_token"]
    login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    body = login.json()
    return body["user"], body["csrf_token"]


def _auth(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf}


def _create_project(client: TestClient, csrf: str, *, name: str, domain: str) -> dict[str, Any]:
    r = client.post("/api/v1/projects", json={"name": name, "domain": domain}, headers=_auth(csrf))
    assert r.status_code == 201, r.text
    data: dict[str, Any] = r.json()
    return data


async def _exec(sql: str, params: dict[str, Any] | None = None) -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await db.execute(text(sql), params or {})
        await db.commit()


def test_dashboard_summary_numbers_scoping_and_empty(app_client: TestClient, monkeypatch) -> None:
    # User A (owner)
    user_a, csrf_a = _register_and_login(app_client, email="dash-a@example.com", name="Alice")
    pa = _create_project(
        app_client, csrf_a, name="<img src=x onerror=alert(1)>", domain="a.example.com"
    )

    # User B (other)
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    get_settings.cache_clear()
    client_b = TestClient(app_client.app, headers={"Origin": "http://testserver"})
    user_b, csrf_b = _register_and_login(client_b, email="dash-b@example.com", name="Bob")
    pb = _create_project(client_b, csrf_b, name="Other Project", domain="b.example.com")

    async def seed() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            # scans for A
            await db.execute(
                text(
                    "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at,finished_at) VALUES ('sa1',:pa,'/','completed',100,0,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','2026-12-01T00:05:00Z')"
                ),
                {"pa": pa["id"]},
            )
            await db.execute(
                text(
                    "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at,finished_at) VALUES ('sa2',:pa,'/','completed',100,0,'2026-12-02T00:00:00Z','2026-12-02T00:00:00Z','2026-12-02T00:05:00Z')"
                ),
                {"pa": pa["id"]},
            )
            await db.execute(
                text(
                    "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at,finished_at) VALUES ('sa3',:pa,'/','failed',10,0,'2026-12-03T00:00:00Z','2026-12-03T00:00:00Z','2026-12-03T00:01:00Z')"
                ),
                {"pa": pa["id"]},
            )
            # scan for B
            await db.execute(
                text(
                    "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at,finished_at) VALUES ('sb1',:pb,'/','completed',100,0,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','2026-12-01T00:05:00Z')"
                ),
                {"pb": pb["id"]},
            )

            findings = [
                (
                    "fa-open-crit",
                    pa["id"],
                    "TLS-001",
                    "/",
                    "tls",
                    "tls",
                    "critical",
                    "high",
                    "open",
                    None,
                ),
                (
                    "fa-open-high",
                    pa["id"],
                    "HDR-001",
                    "/",
                    "hsts",
                    "headers",
                    "high",
                    "high",
                    "open",
                    None,
                ),
                (
                    "fa-open-med",
                    pa["id"],
                    "HDR-002",
                    "/",
                    "csp",
                    "headers",
                    "medium",
                    "high",
                    "open",
                    None,
                ),
                (
                    "fa-resolved",
                    pa["id"],
                    "HDR-003",
                    "/",
                    "xfo",
                    "headers",
                    "low",
                    "high",
                    "resolved",
                    "not_observed",
                ),
                (
                    "fa-fp",
                    pa["id"],
                    "HDR-004",
                    "/",
                    "xcto",
                    "headers",
                    "low",
                    "high",
                    "false_positive",
                    "manual reason",
                ),
                (
                    "fa-ar",
                    pa["id"],
                    "HDR-005",
                    "/",
                    "rp",
                    "headers",
                    "info",
                    "high",
                    "accepted_risk",
                    "manual reason",
                ),
            ]
            for fid, pid, check, endpoint, subject, cat, sev, conf, status, reason in findings:
                await db.execute(
                    text(
                        "INSERT INTO findings (id,project_id,check_id,endpoint,subject,category,severity,confidence,status,status_reason,first_seen_at,last_seen_at) VALUES (:id,:pid,:check,:endpoint,:subject,:cat,:sev,:conf,:status,:reason,'2026-12-01T00:00:00Z','2026-12-02T00:00:00Z')"
                    ),
                    {
                        "id": fid,
                        "pid": pid,
                        "check": check,
                        "endpoint": endpoint,
                        "subject": subject,
                        "cat": cat,
                        "sev": sev,
                        "conf": conf,
                        "status": status,
                        "reason": reason,
                    },
                )
            # other user's finding
            await db.execute(
                text(
                    "INSERT INTO findings (id,project_id,check_id,endpoint,subject,category,severity,confidence,status,status_reason,first_seen_at,last_seen_at) VALUES ('fb-open',:pb,'TLS-001','/','tls','tls','critical','high','open',NULL,'2026-12-01T00:00:00Z','2026-12-02T00:00:00Z')"
                ),
                {"pb": pb["id"]},
            )

            # occurrences for trend
            for scan_id, fid in [
                ("sa1", "fa-open-crit"),
                ("sa1", "fa-open-high"),
                ("sa2", "fa-open-crit"),
                ("sa2", "fa-open-high"),
                ("sa2", "fa-open-med"),
            ]:
                await db.execute(
                    text(
                        "INSERT INTO finding_occurrences (finding_id,scan_id,evidence) VALUES (:f,:s,:e)"
                    ),
                    {"f": fid, "s": scan_id, "e": "<script>alert(1)</script>"},
                )
            await db.execute(
                text(
                    "INSERT INTO finding_occurrences (finding_id,scan_id,evidence) VALUES ('fb-open','sb1','other-secret')"
                ),
                {},
            )

            # audit logs: A's own status change + B's status change
            await db.execute(
                text(
                    "INSERT INTO audit_logs (id,user_id,action,target,ip,created_at) VALUES ('al1',:ua,'finding.status_change','fa-fp:open->false_positive','127.0.0.1','2026-12-02T01:00:00Z')"
                ),
                {"ua": user_a["id"]},
            )
            await db.execute(
                text(
                    "INSERT INTO audit_logs (id,user_id,action,target,ip,created_at) VALUES ('al-other',:ub,'finding.status_change','fb-open:open->accepted_risk','127.0.0.1','2026-12-02T02:00:00Z')"
                ),
                {"ub": user_b["id"]},
            )
            await db.commit()

    asyncio.run(seed())

    r = app_client.get("/api/v1/dashboard/summary")
    assert r.status_code == 200
    body = r.json()

    # totals/scoping
    assert body["totals"]["projects"] == 1
    assert body["totals"]["scans"] == 3
    assert body["totals"]["findings"] == 3  # open only
    assert body["resolved"] == 1
    assert body["open_critical"] == 1
    assert body["open_high"] == 1

    # severity counts for open findings only (not resolved/fp/ar)
    assert body["severity"] == {"critical": 1, "high": 1, "medium": 1, "low": 0, "info": 0}

    # recent scans max 5, scoped to A, includes findings_count
    assert len(body["recent_scans"]) == 3
    assert all(s["project_id"] == pa["id"] for s in body["recent_scans"])
    assert body["recent_scans"][0]["id"] == "sa3"  # newest first
    scan_map = {s["id"]: s for s in body["recent_scans"]}
    assert scan_map["sa2"]["findings_count"] == 3
    assert scan_map["sa1"]["findings_count"] == 2

    # projects summary
    assert len(body["projects"]) == 1
    proj = body["projects"][0]
    assert proj["name"] == "<img src=x onerror=alert(1)>"  # plain string, not escaped/stripped
    assert proj["open_findings"] == 3
    assert proj["last_scan_status"] == "failed"  # sa3 is newest

    # events: only A's own; includes status change and scan completions; no B data
    event_types = [e["type"] for e in body["events"]]
    assert "finding_status_change" in event_types
    assert "scan_completed" in event_types
    assert all("fb-open" not in str(e) for e in body["events"])
    assert all("sb1" not in str(e) for e in body["events"])
    assert all(e.get("project_id") != pb["id"] for e in body["events"])
    # no secrets in events
    for e in body["events"]:
        assert "other-secret" not in str(e)
        assert (
            "script" not in str(e).lower() or "scan completed" in str(e).lower()
        )  # name is plain string in message? message uses project name
    assert len(body["events"]) <= 10

    # trend: last 14 completed scans for user only, chronological
    assert len(body["trend"]) == 2
    assert [t["scan_id"] for t in body["trend"]] == ["sa1", "sa2"]
    assert body["trend"][0]["findings_seen"] == 2
    assert body["trend"][1]["findings_seen"] == 3
    assert all(t["project_id"] == pa["id"] for t in body["trend"])
    # no other user data
    assert all(t["scan_id"] != "sb1" for t in body["trend"])

    # hostile evidence is not returned anywhere in dashboard (dashboard doesn't return evidence)
    # but ensure response is plain JSON strings (no HTML interpretation) - already asserted above.

    # empty account
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    get_settings.cache_clear()
    client_c = TestClient(app_client.app, headers={"Origin": "http://testserver"})
    _register_and_login(client_c, email="dash-c@example.com", name="Empty")
    r2 = client_c.get("/api/v1/dashboard/summary")
    assert r2.status_code == 200
    empty = r2.json()
    assert empty["totals"] == {"projects": 0, "scans": 0, "findings": 0}
    assert empty["resolved"] == 0
    assert empty["open_critical"] == 0
    assert empty["open_high"] == 0
    assert empty["severity"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert empty["recent_scans"] == []
    assert empty["projects"] == []
    assert empty["events"] == []
    assert empty["trend"] == []


def test_dashboard_query_count_does_not_grow_with_findings(app_client: TestClient) -> None:
    _, csrf = _register_and_login(app_client, email="dash-q@example.com", name="Q")
    p = _create_project(app_client, csrf, name="QProj", domain="q.example.com")

    async def seed(n: int) -> None:
        session_local = get_session_local()
        async with session_local() as db:
            # one completed scan for trend/recent scans
            await db.execute(
                text(
                    "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at,finished_at) VALUES ('sq1',:p,'/','completed',100,0,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z','2026-12-01T00:05:00Z')"
                ),
                {"p": p["id"]},
            )
            for i in range(n):
                fid = f"fq-{i}"
                sev = ["critical", "high", "medium", "low", "info"][i % 5]
                st = ["open", "resolved", "false_positive", "accepted_risk", "open"][i % 5]
                check = f"HDR-{(i % 5) + 1:03d}"
                await db.execute(
                    text(
                        "INSERT INTO findings (id,project_id,check_id,endpoint,subject,category,severity,confidence,status,status_reason,first_seen_at,last_seen_at) VALUES (:id,:pid,:check,'/',:subject,'headers',:sev,'high',:st,NULL,'2026-12-01T00:00:00Z','2026-12-02T00:00:00Z')"
                    ),
                    {
                        "id": fid,
                        "pid": p["id"],
                        "check": check,
                        "subject": f"sub-{i}",
                        "sev": sev,
                        "st": st,
                    },
                )
                await db.execute(
                    text(
                        "INSERT INTO finding_occurrences (finding_id,scan_id,evidence) VALUES (:f,'sq1','ev')"
                    ),
                    {"f": fid},
                )
            await db.commit()

    asyncio.run(seed(5))

    engine = get_engine().sync_engine
    statements: list[str] = []

    def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", before_cursor_execute)
    try:
        r1 = app_client.get("/api/v1/dashboard/summary")
        assert r1.status_code == 200
    finally:
        event.remove(engine, "before_cursor_execute", before_cursor_execute)
    count_5 = len(statements)

    # add 195 more findings (total 200) in a new project context? easier add to same project
    async def seed_more(start: int, end: int) -> None:
        session_local = get_session_local()
        async with session_local() as db:
            for i in range(start, end):
                fid = f"fq-{i}"
                sev = ["critical", "high", "medium", "low", "info"][i % 5]
                st = ["open", "resolved", "false_positive", "accepted_risk", "open"][i % 5]
                check = f"HDR-{(i % 5) + 1:03d}"
                await db.execute(
                    text(
                        "INSERT INTO findings (id,project_id,check_id,endpoint,subject,category,severity,confidence,status,status_reason,first_seen_at,last_seen_at) VALUES (:id,:pid,:check,'/',:subject,'headers',:sev,'high',:st,NULL,'2026-12-01T00:00:00Z','2026-12-02T00:00:00Z')"
                    ),
                    {
                        "id": fid,
                        "pid": p["id"],
                        "check": check,
                        "subject": f"sub-{i}",
                        "sev": sev,
                        "st": st,
                    },
                )
                await db.execute(
                    text(
                        "INSERT INTO finding_occurrences (finding_id,scan_id,evidence) VALUES (:f,'sq1','ev')"
                    ),
                    {"f": fid},
                )
            await db.commit()

    asyncio.run(seed_more(5, 200))

    statements2: list[str] = []

    def before2(conn, cursor, statement, parameters, context, executemany):
        statements2.append(statement)

    event.listen(engine, "before_cursor_execute", before2)
    try:
        r2 = app_client.get("/api/v1/dashboard/summary")
        assert r2.status_code == 200
    finally:
        event.remove(engine, "before_cursor_execute", before2)
    count_200 = len(statements2)

    # Same number of queries (aggregate SQL), not proportional to finding rows.
    assert count_200 == count_5
    # sanity: response still correct
    body = r2.json()
    assert body["totals"]["projects"] == 1
    assert body["totals"]["findings"] > 0
