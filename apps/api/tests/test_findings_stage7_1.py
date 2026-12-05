from __future__ import annotations

# mypy: disable-error-code="no-untyped-def,no-untyped-call"
import asyncio
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.db.session import get_session_local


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
        assert s.status_code == 200, s.text
        body = s.json()
        return body["user"], body["csrf_token"]
    login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    body = login.json()
    return body["user"], body["csrf_token"]


def _auth_headers(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf}


def _create_project(client: TestClient, csrf: str, *, name: str, domain: str) -> dict[str, Any]:
    r = client.post(
        "/api/v1/projects", json={"name": name, "domain": domain}, headers=_auth_headers(csrf)
    )
    assert r.status_code == 201, r.text
    data: dict[str, Any] = r.json()
    return data


async def _insert_finding(
    *,
    finding_id: str,
    project_id: str,
    check_id: str,
    endpoint: str,
    subject: str,
    category: str,
    severity: str,
    confidence: str,
    status: str,
    status_reason: str | None,
    first_seen_at: str,
    last_seen_at: str,
) -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await db.execute(
            text(
                """INSERT INTO findings (id, project_id, check_id, endpoint, subject, category, severity, confidence, status, status_reason, first_seen_at, last_seen_at) VALUES (:id,:project_id,:check_id,:endpoint,:subject,:category,:severity,:confidence,:status,:status_reason,:first_seen_at,:last_seen_at)"""
            ),
            {
                "id": finding_id,
                "project_id": project_id,
                "check_id": check_id,
                "endpoint": endpoint,
                "subject": subject,
                "category": category,
                "severity": severity,
                "confidence": confidence,
                "status": status,
                "status_reason": status_reason,
                "first_seen_at": first_seen_at,
                "last_seen_at": last_seen_at,
            },
        )
        await db.commit()


async def _insert_scan(*, scan_id: str, project_id: str, status: str = "completed") -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await db.execute(
            text(
                """INSERT INTO scans (id, project_id, path, status, progress, cancel_requested, authorized_at, created_at) VALUES (:id,:project_id,'/',:status,100,0,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z')"""
            ),
            {"id": scan_id, "project_id": project_id, "status": status},
        )
        await db.commit()


async def _insert_occurrence(*, finding_id: str, scan_id: str, evidence: str) -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await db.execute(
            text(
                """INSERT INTO finding_occurrences (finding_id, scan_id, evidence) VALUES (:finding_id,:scan_id,:evidence)"""
            ),
            {"finding_id": finding_id, "scan_id": scan_id, "evidence": evidence},
        )
        await db.commit()


def test_findings_list_ownership_and_filters(app_client: TestClient, monkeypatch) -> None:
    _, csrf_a = _register_and_login(app_client, email="a@example.com")
    pa = _create_project(app_client, csrf_a, name="A", domain="a.example.com")

    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    from app.core.config import get_settings

    get_settings.cache_clear()
    client_b = TestClient(app_client.app, headers={"Origin": "http://testserver"})
    _, csrf_b = _register_and_login(client_b, email="b@example.com")
    pb = _create_project(client_b, csrf_b, name="B", domain="b.example.com")

    async def seed():
        await _insert_finding(
            finding_id="f1",
            project_id=pa["id"],
            check_id="HDR-001",
            endpoint="https://a.example.com/",
            subject="strict-transport-security",
            category="headers",
            severity="medium",
            confidence="high",
            status="open",
            status_reason=None,
            first_seen_at="2026-12-01T00:00:00Z",
            last_seen_at="2026-12-02T00:00:00Z",
        )
        await _insert_finding(
            finding_id="f2",
            project_id=pa["id"],
            check_id="TLS-001",
            endpoint="https://a.example.com/",
            subject="tls",
            category="tls",
            severity="high",
            confidence="high",
            status="resolved",
            status_reason="not_observed",
            first_seen_at="2026-12-01T00:00:00Z",
            last_seen_at="2026-12-03T00:00:00Z",
        )
        await _insert_finding(
            finding_id="f3",
            project_id=pb["id"],
            check_id="HDR-002",
            endpoint="https://b.example.com/",
            subject="content-security-policy",
            category="headers",
            severity="medium",
            confidence="high",
            status="open",
            status_reason=None,
            first_seen_at="2026-12-01T00:00:00Z",
            last_seen_at="2026-12-01T00:00:00Z",
        )

    asyncio.run(seed())

    r = app_client.get("/api/v1/findings")
    assert r.status_code == 200
    body = r.json()
    assert {i["id"] for i in body["items"]} == {"f1", "f2"}
    assert body["total"] == 2

    assert [
        i["id"]
        for i in app_client.get(
            "/api/v1/findings", params={"project_id": pa["id"], "severity": "high"}
        ).json()["items"]
    ] == ["f2"]
    assert [
        i["id"]
        for i in app_client.get("/api/v1/findings", params={"status": "open"}).json()["items"]
    ] == ["f1"]
    assert [
        i["id"]
        for i in app_client.get("/api/v1/findings", params={"check_id": "HDR-001"}).json()["items"]
    ] == ["f1"]
    assert [
        i["id"]
        for i in app_client.get("/api/v1/findings", params={"category": "tls"}).json()["items"]
    ] == ["f2"]

    for params in [
        {"severity": "nope"},
        {"status": "nope"},
        {"category": "nope"},
        {"check_id": "HDR-999"},
        {"sort": "created_at"},
    ]:
        bad = app_client.get("/api/v1/findings", params=params)
        assert bad.status_code == 422, (params, bad.text)


def test_findings_severity_sort_uses_rank_not_alpha(app_client: TestClient) -> None:
    _, csrf = _register_and_login(app_client, email="rank@example.com")
    p = _create_project(app_client, csrf, name="P", domain="rank.example.com")

    async def seed():
        for fid, sev in [
            ("i", "info"),
            ("m", "medium"),
            ("c", "critical"),
            ("l", "low"),
            ("h", "high"),
        ]:
            await _insert_finding(
                finding_id=fid,
                project_id=p["id"],
                check_id=f"HDR-00{ord(fid) % 5 + 1}",
                endpoint="https://rank.example.com/",
                subject=f"s-{fid}",
                category="headers",
                severity=sev,
                confidence="high",
                status="open",
                status_reason=None,
                first_seen_at="2026-12-01T00:00:00Z",
                last_seen_at="2026-12-01T00:00:00Z",
            )

    asyncio.run(seed())

    # "-" means most severe first (critical -> info), matching "-last_seen_at" = newest first.
    r = app_client.get("/api/v1/findings", params={"sort": "-severity", "page_size": 50})
    assert r.status_code == 200
    assert [i["severity"] for i in r.json()["items"]] == [
        "critical",
        "high",
        "medium",
        "low",
        "info",
    ]
    r = app_client.get("/api/v1/findings", params={"sort": "severity", "page_size": 50})
    assert [i["severity"] for i in r.json()["items"]] == [
        "info",
        "low",
        "medium",
        "high",
        "critical",
    ]


def test_finding_detail_ownership_occurrences_remediation(
    app_client: TestClient, monkeypatch
) -> None:
    _, csrf_a = _register_and_login(app_client, email="da@example.com")
    p = _create_project(app_client, csrf_a, name="P", domain="detail.example.com")

    async def seed():
        await _insert_scan(scan_id="s1", project_id=p["id"])
        await _insert_scan(scan_id="s2", project_id=p["id"])
        await _insert_finding(
            finding_id="fd1",
            project_id=p["id"],
            check_id="HDR-001",
            endpoint="https://detail.example.com/",
            subject="strict-transport-security",
            category="headers",
            severity="medium",
            confidence="high",
            status="open",
            status_reason=None,
            first_seen_at="2026-12-01T00:00:00Z",
            last_seen_at="2026-12-02T00:00:00Z",
        )
        await _insert_occurrence(
            finding_id="fd1", scan_id="s1", evidence="Missing Strict-Transport-Security header"
        )
        await _insert_occurrence(
            finding_id="fd1", scan_id="s2", evidence="Missing Strict-Transport-Security header"
        )

    asyncio.run(seed())

    r = app_client.get("/api/v1/findings/fd1")
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == "fd1"
    assert (
        body["remediation"]
        == "Add a Strict-Transport-Security header with a strong max-age (e.g. max-age=31536000; includeSubDomains) after confirming HTTPS works everywhere."
    )
    assert len(body["occurrences"]) == 2
    assert body["occurrences"][0]["scan_id"] in {"s1", "s2"}
    assert body["evidence"] == body["occurrences"][0]["evidence"]
    assert "<" not in body["evidence"]

    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    from app.core.config import get_settings

    get_settings.cache_clear()
    client_b = TestClient(app_client.app, headers={"Origin": "http://testserver"})
    _register_and_login(client_b, email="db@example.com")
    r2 = client_b.get("/api/v1/findings/fd1")
    assert r2.status_code == 404


def test_scan_detail_findings_ordered_by_severity_rank(app_client: TestClient) -> None:
    _, csrf = _register_and_login(app_client, email="scanrank@example.com")
    p = _create_project(app_client, csrf, name="P", domain="scanrank.example.com")

    async def seed():
        await _insert_scan(scan_id="scan-rank", project_id=p["id"])
        for fid, sev, check in [
            ("f-info", "info", "INF-002"),
            ("f-high", "high", "TLS-001"),
            ("f-med", "medium", "HDR-001"),
            ("f-low", "low", "HDR-003"),
        ]:
            cat = (
                "headers"
                if check.startswith("HDR")
                else ("tls" if check.startswith("TLS") else "disclosure")
            )
            await _insert_finding(
                finding_id=fid,
                project_id=p["id"],
                check_id=check,
                endpoint="https://scanrank.example.com/",
                subject=f"s-{fid}",
                category=cat,
                severity=sev,
                confidence="high",
                status="open",
                status_reason=None,
                first_seen_at="2026-12-01T00:00:00Z",
                last_seen_at="2026-12-01T00:00:00Z",
            )
            await _insert_occurrence(finding_id=fid, scan_id="scan-rank", evidence="evidence")

    asyncio.run(seed())

    r = app_client.get("/api/v1/scans/scan-rank")
    assert r.status_code == 200
    findings = r.json()["findings"]
    assert [f["severity"] for f in findings] == ["high", "medium", "low", "info"]
    assert all("remediation" in f and f["remediation"] for f in findings)
