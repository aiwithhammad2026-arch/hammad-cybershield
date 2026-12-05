from __future__ import annotations

# mypy: disable-error-code="no-untyped-def,no-untyped-call"
import asyncio
import concurrent.futures
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import get_settings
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


def _auth(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf}


def _create_project(client: TestClient, csrf: str, *, name: str, domain: str) -> dict[str, Any]:
    r = client.post("/api/v1/projects", json={"name": name, "domain": domain}, headers=_auth(csrf))
    assert r.status_code == 201, r.text
    data: dict[str, Any] = r.json()
    return data


async def _insert_finding(
    *,
    finding_id: str,
    project_id: str,
    status: str = "open",
    status_reason: str | None = None,
    subject: str = "strict-transport-security",
) -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await db.execute(
            text(
                """
            INSERT INTO findings (id, project_id, check_id, endpoint, subject, category, severity,
              confidence, status, status_reason, first_seen_at, last_seen_at)
            VALUES (:id,:project_id,'HDR-001','https://example.com/',:subject,
              'headers','medium','high',:status,:status_reason,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z')
        """
            ),
            {
                "id": finding_id,
                "project_id": project_id,
                "status": status,
                "status_reason": status_reason,
                "subject": subject,
            },
        )
        await db.commit()


async def _count_audit(action: str, target_like: str) -> int:
    session_local = get_session_local()
    async with session_local() as db:
        r = await db.execute(
            text("SELECT COUNT(*) FROM audit_logs WHERE action=:a AND target LIKE :t"),
            {"a": action, "t": target_like},
        )
        return int(r.scalar_one())


async def _get_finding_row(finding_id: str) -> dict[str, Any]:
    session_local = get_session_local()
    async with session_local() as db:
        r = await db.execute(
            text("SELECT status, status_reason, last_seen_at FROM findings WHERE id=:id"),
            {"id": finding_id},
        )
        row = r.mappings().one()
        return dict(row)


async def _insert_scan(*, scan_id: str, project_id: str) -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await db.execute(
            text(
                """
            INSERT INTO scans (id, project_id, path, status, progress, cancel_requested, authorized_at, created_at)
            VALUES (:id,:project_id,'/', 'completed', 100, 0, '2026-12-01T00:00:00Z','2026-12-01T00:00:00Z')
        """
            ),
            {"id": scan_id, "project_id": project_id},
        )
        await db.commit()


async def _insert_occurrence(*, finding_id: str, scan_id: str, evidence: str = "ev") -> None:
    session_local = get_session_local()
    async with session_local() as db:
        await db.execute(
            text(
                "INSERT INTO finding_occurrences (finding_id, scan_id, evidence) VALUES (:f,:s,:e)"
            ),
            {"f": finding_id, "s": scan_id, "e": evidence},
        )
        await db.commit()


def test_patch_finding_transitions_audit_and_validation(app_client: TestClient) -> None:
    _, csrf = _register_and_login(app_client, email="owner@example.com")
    p = _create_project(app_client, csrf, name="P", domain="p.example.com")

    async def seed():
        for fid, st in [
            ("f-open", "open"),
            ("f-fp", "false_positive"),
            ("f-ar", "accepted_risk"),
            ("f-res", "resolved"),
        ]:
            await _insert_finding(
                finding_id=fid,
                project_id=p["id"],
                status=st,
                status_reason="old reason" if st != "open" else None,
                subject=f"sub-{fid}",
            )

    asyncio.run(seed())

    # allowed transitions
    allowed = [
        ("f-open", "false_positive", "this is a reason"),
        ("f-open", "accepted_risk", "accepted risk reason"),
        ("f-fp", "open", None),
        ("f-fp", "accepted_risk", "switched to accepted"),
        ("f-ar", "open", None),
        ("f-ar", "false_positive", "switched to fp"),
        ("f-res", "open", None),
    ]
    for i, (src_id, target, reason) in enumerate(allowed):
        fid = f"t{i}-{src_id}-{target}"
        src_status = {
            "f-open": "open",
            "f-fp": "false_positive",
            "f-ar": "accepted_risk",
            "f-res": "resolved",
        }[src_id]
        asyncio.run(
            _insert_finding(
                finding_id=fid,
                project_id=p["id"],
                status=src_status,
                status_reason="prior" if src_status != "open" else None,
                subject=f"sub-{fid}",
            )
        )
        r = app_client.patch(
            f"/api/v1/findings/{fid}",
            json={"status": target, "reason": reason},
            headers=_auth(csrf),
        )
        assert r.status_code == 200, (src_status, target, r.text)
        body = r.json()
        assert body["status"] == target
        if target in {"false_positive", "accepted_risk"}:
            assert body["status_reason"] == reason
        else:
            assert body["status_reason"] is None
        count = asyncio.run(_count_audit("finding.status_change", f"{fid}:{src_status}->{target}"))
        assert count == 1

    # forbidden: cannot set resolved manually
    asyncio.run(
        _insert_finding(
            finding_id="no-res", project_id=p["id"], status="open", subject="sub-no-res"
        )
    )
    r = app_client.patch(
        "/api/v1/findings/no-res",
        json={"status": "resolved", "reason": None},
        headers=_auth(csrf),
    )
    assert r.status_code == 422
    assert asyncio.run(_count_audit("finding.status_change", "no-res:%")) == 0

    # forbidden transitions
    forbidden = [
        ("resolved", "false_positive"),
        ("resolved", "accepted_risk"),
        ("false_positive", "resolved"),
        ("accepted_risk", "resolved"),
        ("open", "resolved"),
    ]
    for j, (src, dst) in enumerate(forbidden):
        fid = f"bad{j}"
        asyncio.run(
            _insert_finding(
                finding_id=fid,
                project_id=p["id"],
                status=src,
                status_reason="r" if src != "open" else None,
                subject=f"sub-{fid}",
            )
        )
        payload = (
            {"status": dst, "reason": "reason ok"}
            if dst in {"false_positive", "accepted_risk"}
            else {"status": dst, "reason": None}
        )
        r = app_client.patch(f"/api/v1/findings/{fid}", json=payload, headers=_auth(csrf))
        assert r.status_code == 422, (src, dst, r.text)
        assert asyncio.run(_count_audit("finding.status_change", f"{fid}:%")) == 0

    # same status = 200 no audit
    asyncio.run(
        _insert_finding(finding_id="same1", project_id=p["id"], status="open", subject="sub-same1")
    )
    r = app_client.patch(
        "/api/v1/findings/same1", json={"status": "open", "reason": None}, headers=_auth(csrf)
    )
    assert r.status_code == 200
    assert r.json()["status"] == "open"
    assert asyncio.run(_count_audit("finding.status_change", "same1:%")) == 0

    # missing CSRF rejected
    asyncio.run(
        _insert_finding(finding_id="csrf1", project_id=p["id"], status="open", subject="sub-csrf1")
    )
    r = app_client.patch(
        "/api/v1/findings/csrf1", json={"status": "false_positive", "reason": "reason ok"}
    )
    assert r.status_code == 403
    assert asyncio.run(_count_audit("finding.status_change", "csrf1:%")) == 0

    # reason validation
    asyncio.run(
        _insert_finding(
            finding_id="reason1", project_id=p["id"], status="open", subject="sub-reason1"
        )
    )
    r = app_client.patch(
        "/api/v1/findings/reason1",
        json={"status": "false_positive", "reason": None},
        headers=_auth(csrf),
    )
    assert r.status_code == 422
    r = app_client.patch(
        "/api/v1/findings/reason1",
        json={"status": "false_positive", "reason": " a "},
        headers=_auth(csrf),
    )
    assert r.status_code == 422
    r = app_client.patch(
        "/api/v1/findings/reason1",
        json={"status": "false_positive", "reason": "x" * 501},
        headers=_auth(csrf),
    )
    assert r.status_code == 422
    r = app_client.patch(
        "/api/v1/findings/reason1",
        json={"status": "accepted_risk", "reason": "a\u0000\u0001b"},
        headers=_auth(csrf),
    )
    assert r.status_code == 422
    r = app_client.patch(
        "/api/v1/findings/reason1",
        json={"status": "accepted_risk", "reason": "ab\u0000cd reason"},
        headers=_auth(csrf),
    )
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "accepted_risk"
    assert "\x00" not in (body["status_reason"] or "")
    assert body["status_reason"] == "abcd reason"
    assert asyncio.run(_count_audit("finding.status_change", "reason1:%")) == 1


def test_patch_finding_other_user_gets_404(app_client: TestClient, monkeypatch) -> None:
    _, csrf_a = _register_and_login(app_client, email="a2@example.com")
    p = _create_project(app_client, csrf_a, name="P", domain="own.example.com")
    asyncio.run(
        _insert_finding(
            finding_id="owned1", project_id=p["id"], status="open", subject="sub-owned1"
        )
    )

    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    get_settings.cache_clear()
    client_b = TestClient(app_client.app, headers={"Origin": "http://testserver"})
    _, csrf_b = _register_and_login(client_b, email="b2@example.com")

    r = client_b.patch(
        "/api/v1/findings/owned1",
        json={"status": "false_positive", "reason": "reason ok"},
        headers=_auth(csrf_b),
    )
    assert r.status_code == 404
    assert asyncio.run(_count_audit("finding.status_change", "owned1:%")) == 0
    row = asyncio.run(_get_finding_row("owned1"))
    assert row["status"] == "open"


def test_patch_finding_concurrency_exactly_one_audit(app_client: TestClient) -> None:
    _, _csrf = _register_and_login(app_client, email="conc@example.com")
    p = _create_project(app_client, _csrf, name="P", domain="conc.example.com")
    asyncio.run(
        _insert_finding(finding_id="conc1", project_id=p["id"], status="open", subject="sub-conc1")
    )

    def do_patch():
        c = TestClient(app_client.app, headers={"Origin": "http://testserver"})
        login = c.post(
            "/api/v1/auth/login",
            json={"email": "conc@example.com", "password": "long-enough-password-123"},
        )
        assert login.status_code == 200
        s = c.get("/api/v1/auth/session")
        assert s.status_code == 200
        token = s.json()["csrf_token"]
        return c.patch(
            "/api/v1/findings/conc1",
            json={"status": "false_positive", "reason": "parallel reason"},
            headers={"X-CSRF-Token": token},
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda _: do_patch(), range(8)))

    codes = sorted([r.status_code for r in results])
    # All requests must be handled safely (winner 200, losers 409 or idempotent 200-noop).
    assert set(codes).issubset({200, 409})
    assert codes.count(200) >= 1
    row = asyncio.run(_get_finding_row("conc1"))
    assert row["status"] == "false_positive"
    assert row["status_reason"] == "parallel reason"
    # exactly one audit entry and no lost update
    assert asyncio.run(_count_audit("finding.status_change", "conc1:%")) == 1


def test_scanner_reopens_only_resolved_and_records_occurrence(app_client: TestClient) -> None:
    _, csrf = _register_and_login(app_client, email="scan@example.com")
    p = _create_project(app_client, csrf, name="P", domain="scan.example.com")
    asyncio.run(_insert_scan(scan_id="scan-a", project_id=p["id"]))
    asyncio.run(_insert_scan(scan_id="scan-b", project_id=p["id"]))

    cases = [
        ("s-open", "open", "sub-open"),
        ("s-res", "resolved", "sub-res"),
        ("s-fp", "false_positive", "sub-fp"),
        ("s-ar", "accepted_risk", "sub-ar"),
    ]

    async def seed():
        session_local = get_session_local()
        async with session_local() as db:
            for fid, st, subject in cases:
                await db.execute(
                    text(
                        "INSERT INTO findings (id, project_id, check_id, endpoint, subject, category, severity, "
                        "confidence, status, status_reason, first_seen_at, last_seen_at) "
                        "VALUES (:id,:project_id,'HDR-001','https://example.com/',:subject,'headers','medium',"
                        "'high',:status,:status_reason,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z')"
                    ),
                    {
                        "id": fid,
                        "project_id": p["id"],
                        "subject": subject,
                        "status": st,
                        "status_reason": "manual"
                        if st in {"false_positive", "accepted_risk"}
                        else None,
                    },
                )
                await db.execute(
                    text(
                        "INSERT INTO finding_occurrences (finding_id, scan_id, evidence) VALUES (:f,'scan-a','old')"
                    ),
                    {"f": fid},
                )
            await db.commit()

    asyncio.run(seed())

    async def run_scanner_record():
        from app.db.session import get_session_local
        from app.modules.scans.repository import record_finding

        session_local = get_session_local()
        async with session_local() as db:
            for _fid, _st, subject in cases:
                await record_finding(
                    db,
                    project_id=p["id"],
                    scan_id="scan-b",
                    check_id="HDR-001",
                    endpoint="https://example.com/",
                    subject=subject,
                    category="headers",
                    severity="medium",
                    confidence="high",
                    evidence="new-evidence",
                )
            await db.commit()

    asyncio.run(run_scanner_record())

    rows = {fid: asyncio.run(_get_finding_row(fid)) for fid, _, _ in cases}
    assert rows["s-open"]["status"] == "open"
    assert rows["s-res"]["status"] == "open"  # reopened (only resolved)
    assert rows["s-res"]["status_reason"] is None
    assert rows["s-fp"]["status"] == "false_positive"  # stays
    assert rows["s-fp"]["status_reason"] == "manual"
    assert rows["s-ar"]["status"] == "accepted_risk"  # stays
    assert rows["s-ar"]["status_reason"] == "manual"

    async def check_occurrences():
        session_local = get_session_local()
        async with session_local() as db:
            out = {}
            for fid, _, _ in cases:
                r = await db.execute(
                    text(
                        "SELECT COUNT(*) FROM finding_occurrences WHERE finding_id=:f AND scan_id='scan-b'"
                    ),
                    {"f": fid},
                )
                out[fid] = int(r.scalar_one())
            return out

    occ = asyncio.run(check_occurrences())
    assert occ == {"s-open": 1, "s-res": 1, "s-fp": 1, "s-ar": 1}
    for fid, _, _ in cases:
        assert rows[fid]["last_seen_at"] != "2026-12-01T00:00:00Z"


def test_patch_while_scanner_writes_same_finding(app_client: TestClient) -> None:
    _, _csrf = _register_and_login(app_client, email="race@example.com")
    p = _create_project(app_client, _csrf, name="P", domain="race.example.com")
    asyncio.run(_insert_scan(scan_id="scan-race", project_id=p["id"]))
    asyncio.run(
        _insert_finding(finding_id="race1", project_id=p["id"], status="open", subject="sub-race1")
    )

    def do_patch():
        c = TestClient(app_client.app, headers={"Origin": "http://testserver"})
        login = c.post(
            "/api/v1/auth/login",
            json={"email": "race@example.com", "password": "long-enough-password-123"},
        )
        assert login.status_code == 200
        token = c.get("/api/v1/auth/session").json()["csrf_token"]
        return c.patch(
            "/api/v1/findings/race1",
            json={"status": "false_positive", "reason": "manual triage"},
            headers={"X-CSRF-Token": token},
        )

    def do_scan_write():
        async def run():
            from app.db.session import get_session_local
            from app.modules.scans.repository import record_finding

            session_local = get_session_local()
            async with session_local() as db:
                await record_finding(
                    db,
                    project_id=p["id"],
                    scan_id="scan-race",
                    check_id="HDR-001",
                    endpoint="https://example.com/",
                    subject="strict-transport-security",
                    category="headers",
                    severity="medium",
                    confidence="high",
                    evidence="scanner-evidence",
                )
                await db.commit()

        asyncio.run(run())
        return "ok"

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        f1 = ex.submit(do_patch)
        f2 = ex.submit(do_scan_write)
        patch_res = f1.result(timeout=30)
        scan_res = f2.result(timeout=30)

    assert scan_res == "ok"
    assert patch_res.status_code in {200, 409}
    row = asyncio.run(_get_finding_row("race1"))
    assert row["status"] in {"open", "false_positive", "accepted_risk", "resolved"}
    audits = asyncio.run(_count_audit("finding.status_change", "race1:%"))
    if patch_res.status_code == 200:
        assert row["status"] == "false_positive"
        assert audits == 1
    else:
        assert audits == 0
