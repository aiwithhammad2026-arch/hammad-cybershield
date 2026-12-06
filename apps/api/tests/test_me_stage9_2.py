from __future__ import annotations

import asyncio
from typing import Any, cast

from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from app.core.config import get_settings
from app.db.models import (
    AuditLog,
    Finding,
    FindingOccurrence,
    Notification,
    PasswordReset,
    Project,
    Report,
    Scan,
    ScanCheck,
    Session,
    User,
)
from app.db.session import get_session_local


def _register_and_login(client: TestClient, *, email: str, name: str = "User") -> tuple[dict[str, Any], str]:
    r = client.post(
        "/api/v1/auth/register",
        json={"name": name, "email": email, "password": "long-enough-password-123", "accept_terms": True},
    )
    assert r.status_code == 201, r.text
    s = client.get("/api/v1/auth/session")
    assert s.status_code == 200
    body = s.json()
    return cast(dict[str, Any], body["user"]), cast(str, body["csrf_token"])


def _headers(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf, "Origin": "http://testserver"}


def _create_project(client: TestClient, csrf: str, *, name: str, domain: str) -> dict[str, Any]:
    r = client.post("/api/v1/projects", json={"name": name, "domain": domain}, headers=_headers(csrf))
    assert r.status_code == 201, r.text
    return cast(dict[str, Any], r.json())


def _run_async(coro: Any) -> Any:
    return asyncio.run(coro)


def _make_report_for_scan(*, scan_id: str, owner_id: str, file_name: str | None = None) -> str:
    """Insert a report row and a PDF file on disk. Returns file_name."""
    from app.modules.reports.storage import new_report_file_name, write_report_file

    settings = get_settings()
    name = file_name or new_report_file_name()
    pdf_bytes = b"%PDF-1.4\n% test\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"
    write_report_file(settings.reports_path, name, pdf_bytes)

    async def _run() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            db.add(Report(scan_id=scan_id, file_name=name, snapshot="{}", size_bytes=len(pdf_bytes)))
            await db.commit()

    _run_async(_run())
    return name


def _create_scan_row(*, project_id: str, status: str = "completed") -> str:
    async def _run() -> str:
        session_local = get_session_local()
        async with session_local() as db:
            scan = Scan(project_id=project_id, path="/", status=status, progress=100 if status == "completed" else 0, cancel_requested=0, authorized_at="2026-01-01T00:00:00Z", created_at="2026-01-01T00:00:00Z")
            db.add(scan)
            await db.flush()
            scan_id = scan.id
            await db.commit()
            return scan_id
    return str(_run_async(_run()))


def _add_finding_rows(*, project_id: str, scan_id: str) -> None:
    async def _run() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            f = Finding(project_id=project_id, check_id="HDR-001", endpoint="https://example.com/", subject="hsts", category="headers", severity="high", confidence="high", status="open", status_reason=None, first_seen_at="2026-01-01T00:00:00Z", last_seen_at="2026-01-01T00:00:00Z")
            db.add(f)
            await db.flush()
            db.add(FindingOccurrence(finding_id=f.id, scan_id=scan_id, evidence="evidence"))
            db.add(ScanCheck(scan_id=scan_id, check_id="HDR-001", outcome="failed"))
            await db.commit()
    _run_async(_run())


def _add_notification(*, user_id: str) -> None:
    async def _run() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            db.add(Notification(user_id=user_id, type="scan_completed", payload='{"scan_id":"x","project_id":"y","status":"completed","new_findings_count":0,"critical_count":0,"high_count":0}'))
            await db.commit()
    _run_async(_run())


def _count_rows_for_user(user_id: str) -> dict[str, int]:
    async def _run() -> dict[str, int]:
        session_local = get_session_local()
        async with session_local() as db:
            out: dict[str, int] = {}
            for name, model in [("users", User), ("sessions", Session), ("password_resets", PasswordReset), ("notifications", Notification)]:
                res = await db.execute(select(func.count()).select_from(model).where(getattr(model, "id" if name == "users" else "user_id") == user_id))
                out[name] = int(res.scalar_one())
            # projects and descendants
            proj_ids = [r[0] for r in (await db.execute(select(Project.id).where(Project.owner_id == user_id))).all()]
            out["projects"] = len(proj_ids)
            if proj_ids:
                scan_ids = [r[0] for r in (await db.execute(select(Scan.id).where(Scan.project_id.in_(proj_ids)))).all()]
                out["scans"] = len(scan_ids)
                if scan_ids:
                    out["scan_checks"] = int((await db.execute(select(func.count()).select_from(ScanCheck).where(ScanCheck.scan_id.in_(scan_ids)))).scalar_one())
                    out["reports"] = int((await db.execute(select(func.count()).select_from(Report).where(Report.scan_id.in_(scan_ids)))).scalar_one())
                    finding_ids = [r[0] for r in (await db.execute(select(Finding.id).where(Finding.project_id.in_(proj_ids)))).all()]
                    out["findings"] = len(finding_ids)
                    if finding_ids:
                        out["finding_occurrences"] = int((await db.execute(select(func.count()).select_from(FindingOccurrence).where(FindingOccurrence.finding_id.in_(finding_ids)))).scalar_one())
                    else:
                        out["finding_occurrences"] = 0
                else:
                    out["scan_checks"] = 0
                    out["reports"] = 0
                    out["findings"] = 0
                    out["finding_occurrences"] = 0
            else:
                out["scans"] = 0
                out["scan_checks"] = 0
                out["reports"] = 0
                out["findings"] = 0
                out["finding_occurrences"] = 0
            return out
    return cast(dict[str, int], _run_async(_run()))


def test_delete_me_wrong_password_nothing_deleted_session_kept(client: TestClient) -> None:
    user, csrf = _register_and_login(client, email="del1@example.com")
    r = client.request("DELETE", "/api/v1/me", json={"password": "wrong-password-12345"}, headers=_headers(csrf))
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "BAD_CREDENTIALS"
    # session still valid
    me = client.get("/api/v1/me")
    assert me.status_code == 200
    assert me.json()["id"] == user["id"]


def test_delete_me_rate_limited_after_5_failures(client: TestClient) -> None:
    _user, csrf = _register_and_login(client, email="delrl@example.com")
    for i in range(5):
        r = client.request("DELETE", "/api/v1/me", json={"password": "wrong-password-12345"}, headers=_headers(csrf))
        assert r.status_code == 401, (i, r.status_code, r.text)
    r = client.request("DELETE", "/api/v1/me", json={"password": "wrong-password-12345"}, headers=_headers(csrf))
    assert r.status_code == 429
    assert r.json()["error"]["code"] == "RATE_LIMITED"
    assert r.headers.get("Retry-After")
    # nothing deleted
    assert client.get("/api/v1/me").status_code == 200


def test_delete_me_success_deletes_everything_and_clears_cookie(client: TestClient) -> None:
    user, csrf = _register_and_login(client, email="delok@example.com", name="Delete Me")
    project = _create_project(client, csrf, name="P1", domain="delok.example.com")
    scan_id = _create_scan_row(project_id=project["id"], status="completed")
    _add_finding_rows(project_id=project["id"], scan_id=scan_id)
    _add_notification(user_id=user["id"])
    report_name = _make_report_for_scan(scan_id=scan_id, owner_id=user["id"])
    report_path = get_settings().reports_path / report_name
    assert report_path.exists()

    # add a password reset row for the user
    async def _add_reset() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            db.add(PasswordReset(user_id=user["id"], token_hash="hash", expires_at="2099-01-01T00:00:00Z", used_at=None))
            await db.commit()
    _run_async(_add_reset())

    r = client.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123"}, headers=_headers(csrf))
    assert r.status_code == 204, r.text
    # session cookie cleared
    set_cookie = r.headers.get("set-cookie", "").lower()
    assert "session=" in set_cookie

    # old cookie -> 401
    me = client.get("/api/v1/me")
    assert me.status_code == 401
    assert me.json()["error"]["code"] == "NOT_SIGNED_IN"

    # every table zero for user
    counts = _count_rows_for_user(user["id"])
    assert counts == {
        "users": 0,
        "sessions": 0,
        "password_resets": 0,
        "notifications": 0,
        "projects": 0,
        "scans": 0,
        "scan_checks": 0,
        "reports": 0,
        "findings": 0,
        "finding_occurrences": 0,
    }

    # PDF file gone
    assert not report_path.exists()


def test_delete_me_other_user_data_and_pdf_intact(client: TestClient, monkeypatch: Any) -> None:
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    from app.core.config import get_settings as _gs
    _gs.cache_clear()
    user_a, csrf_a = _register_and_login(client, email="dela@example.com", name="A")
    project_a = _create_project(client, csrf_a, name="PA", domain="a-del.example.com")
    scan_a = _create_scan_row(project_id=project_a["id"], status="completed")
    report_a = _make_report_for_scan(scan_id=scan_a, owner_id=user_a["id"])
    path_a = get_settings().reports_path / report_a

    # second user
    client_b = TestClient(client.app, headers={"Origin": "http://testserver"})
    user_b, csrf_b = _register_and_login(client_b, email="delb@example.com", name="B")
    project_b = _create_project(client_b, csrf_b, name="PB", domain="b-del.example.com")
    scan_b = _create_scan_row(project_id=project_b["id"], status="completed")
    report_b = _make_report_for_scan(scan_id=scan_b, owner_id=user_b["id"])
    path_b = get_settings().reports_path / report_b
    assert path_a.exists() and path_b.exists()

    # delete A
    r = client.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123"}, headers=_headers(csrf_a))
    assert r.status_code == 204

    # A gone
    assert not path_a.exists()
    assert _count_rows_for_user(user_a["id"])["users"] == 0

    # B intact
    assert path_b.exists()
    counts_b = _count_rows_for_user(user_b["id"])
    assert counts_b["users"] == 1
    assert counts_b["projects"] == 1
    assert counts_b["scans"] == 1
    assert counts_b["reports"] == 1
    me_b = client_b.get("/api/v1/me")
    assert me_b.status_code == 200
    assert me_b.json()["email"] == "delb@example.com"


def test_delete_me_missing_pdf_file_still_204(client: TestClient) -> None:
    user, csrf = _register_and_login(client, email="delmissing@example.com")
    project = _create_project(client, csrf, name="P", domain="missing.example.com")
    scan_id = _create_scan_row(project_id=project["id"], status="completed")
    report_name = _make_report_for_scan(scan_id=scan_id, owner_id=user["id"])
    path = get_settings().reports_path / report_name
    path.unlink()  # missing at delete time
    assert not path.exists()
    r = client.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123"}, headers=_headers(csrf))
    assert r.status_code == 204
    assert _count_rows_for_user(user["id"])["users"] == 0


def test_delete_me_file_delete_failure_still_204_and_db_gone(client: TestClient, monkeypatch: Any) -> None:
    user, csrf = _register_and_login(client, email="delfail@example.com")
    project = _create_project(client, csrf, name="P", domain="fail.example.com")
    scan_id = _create_scan_row(project_id=project["id"], status="completed")
    report_name = _make_report_for_scan(scan_id=scan_id, owner_id=user["id"])
    path = get_settings().reports_path / report_name
    assert path.exists()

    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("disk error")

    monkeypatch.setattr("app.modules.me.service.delete_report_file", boom)
    r = client.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123"}, headers=_headers(csrf))
    assert r.status_code == 204
    # DB gone even though file delete failed
    assert _count_rows_for_user(user["id"])["users"] == 0
    # file still exists because delete failed (best-effort)
    assert path.exists()
    # monkeypatch auto-restores; DB deletion still committed despite file failure


def test_delete_me_active_scan_blocks_nothing_deleted(client: TestClient, monkeypatch: Any) -> None:
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    from app.core.config import get_settings as _gs
    _gs.cache_clear()
    for status in ("queued", "running"):
        c = TestClient(client.app, headers={"Origin": "http://testserver"})
        email = f"active-{status}@example.com"
        user, csrf = _register_and_login(c, email=email)
        project = _create_project(c, csrf, name="P", domain=f"{status}.example.com")
        _create_scan_row(project_id=project["id"], status=status)
        r = c.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123"}, headers=_headers(csrf))
        assert r.status_code == 409, (status, r.text)
        assert r.json()["error"]["code"] == "SCAN_IN_PROGRESS"
        # nothing deleted
        assert c.get("/api/v1/me").status_code == 200
        assert _count_rows_for_user(user["id"])["users"] == 1


def test_delete_me_old_credentials_fail_same_as_unknown_user(client: TestClient) -> None:
    email = "enum@example.com"
    _user, csrf = _register_and_login(client, email=email, name="Enum")
    r = client.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123"}, headers=_headers(csrf))
    assert r.status_code == 204

    # login with old credentials
    r_old = client.post("/api/v1/auth/login", json={"email": email, "password": "long-enough-password-123"})
    # login with unknown user
    r_unknown = client.post("/api/v1/auth/login", json={"email": "nobody-here@example.com", "password": "long-enough-password-123"})
    assert r_old.status_code == 401
    assert r_unknown.status_code == 401
    assert r_old.json()["error"]["code"] == r_unknown.json()["error"]["code"] == "BAD_CREDENTIALS"
    assert r_old.json()["error"]["message"] == r_unknown.json()["error"]["message"]


def test_delete_me_audit_anonymized_and_other_rows_scrubbed(client: TestClient) -> None:
    user, csrf = _register_and_login(client, email="auditdel@example.com", name="Audit Del")
    user_id = user["id"]

    # create an audit row for this user (login created some; also force one via password change attempt path not needed)
    # there are already audit rows (register/login). Record count.
    async def _snapshot() -> dict[str, Any]:
        session_local = get_session_local()
        async with session_local() as db:
            rows = list((await db.execute(select(AuditLog).where(AuditLog.user_id == user_id).order_by(AuditLog.created_at.asc()))).scalars().all())
            return {"count": len(rows), "has_ip": any(r.ip is not None for r in rows), "actions": [r.action for r in rows]}
    before = _run_async(_snapshot())
    assert before["count"] >= 1
    # ensure at least one row had ip set (register/login may set ip unknown/None depending; force one)
    async def _add_ip_row() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            db.add(AuditLog(user_id=user_id, action="test_action", target=user_id, ip="203.0.113.9", created_at="2026-01-01T00:00:00Z"))
            await db.commit()
    _run_async(_add_ip_row())

    r = client.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123"}, headers=_headers(csrf))
    assert r.status_code == 204

    async def _after() -> dict[str, Any]:
        session_local = get_session_local()
        async with session_local() as db:
            # user is gone
            user_exists = (await db.execute(select(func.count()).select_from(User).where(User.id == user_id))).scalar_one()
            # the success row
            success_rows = list((await db.execute(select(AuditLog).where(AuditLog.action == "account_delete_success"))).scalars().all())
            # old rows that belonged to this user (user_id now NULL because FK SET NULL) - but we can't find by user_id
            # So check there is no row with user_id == user_id
            leftover_by_user = (await db.execute(select(func.count()).select_from(AuditLog).where(AuditLog.user_id == user_id))).scalar_one()
            # all rows with action test_action (our inserted one) should now have ip NULL and user_id NULL
            test_rows = list((await db.execute(select(AuditLog).where(AuditLog.action == "test_action"))).scalars().all())
            return {
                "user_exists": int(user_exists),
                "success_count": len(success_rows),
                "success": success_rows[0] if success_rows else None,
                "leftover_by_user": int(leftover_by_user),
                "test_rows": test_rows,
            }
    after = _run_async(_after())
    assert after["user_exists"] == 0
    assert after["leftover_by_user"] == 0
    assert after["success_count"] == 1
    success = after["success"]
    assert success.user_id is None
    assert success.ip is None
    assert success.action == "account_delete_success"
    assert success.target == "self"
    # no PII in target
    assert "auditdel@example.com" not in (success.target or "")
    assert "Audit Del" not in (success.target or "")
    # other audit rows for this user had ip cleared
    assert len(after["test_rows"]) == 1
    assert after["test_rows"][0].ip is None
    # user_id is NULL due to FK SET NULL (row kept)
    assert after["test_rows"][0].user_id is None


def test_delete_me_signed_out_401(client: TestClient) -> None:
    anon = TestClient(client.app, headers={"Origin": "http://testserver"}, raise_server_exceptions=False)
    r = anon.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "NOT_SIGNED_IN"


def test_delete_me_signed_out_401_missing_body(client: TestClient) -> None:
    anon = TestClient(client.app, headers={"Origin": "http://testserver"}, raise_server_exceptions=False)
    r = anon.request("DELETE", "/api/v1/me")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "NOT_SIGNED_IN"


def test_delete_me_signed_out_401_invalid_body(client: TestClient) -> None:
    anon = TestClient(client.app, headers={"Origin": "http://testserver"}, raise_server_exceptions=False)
    r = anon.request("DELETE", "/api/v1/me", content=b"not-json", headers={"Content-Type": "application/json"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "NOT_SIGNED_IN"


def test_delete_me_csrf_origin_forbidden(client: TestClient) -> None:
    _user, csrf = _register_and_login(client, email="delcsrf@example.com")
    # missing origin/csrf
    r = client.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123"})
    assert r.status_code == 403
    # bad origin
    r2 = client.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123"}, headers={"X-CSRF-Token": csrf, "Origin": "https://evil.example.com"})
    assert r2.status_code == 403


def test_delete_me_unknown_body_fields_422(client: TestClient) -> None:
    _user, csrf = _register_and_login(client, email="del422@example.com")
    r = client.request("DELETE", "/api/v1/me", json={"password": "long-enough-password-123", "extra": "nope"}, headers=_headers(csrf))
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"



def _full_text_search_tables(needles: list[str]) -> list[dict[str, Any]]:
    """Return any (table,column,rowid,value) containing any needle (case-insensitive)."""
    needles_l = [n.lower() for n in needles if n]
    async def _run() -> list[dict[str, Any]]:
        session_local = get_session_local()
        async with session_local() as db:
            tables = [r[0] for r in (await db.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"))).all()]
            hits: list[dict[str, Any]] = []
            for table in tables:
                cols = [r[1] for r in (await db.execute(text(f"PRAGMA table_info('{table}')"))).all()]
                for col in cols:
                    # check text/blob-ish by casting to text
                    for needle in needles_l:
                        rows = (
                            await db.execute(
                                text(
                                    f'SELECT rowid, CAST("{col}" AS TEXT) FROM "{table}" '  # noqa: S608
                                    f'WHERE lower(CAST("{col}" AS TEXT)) LIKE :n'
                                ),
                                {"n": f"%{needle}%"},
                            )
                        ).all()
                        for rowid, val in rows:
                            hits.append({"table": table, "column": col, "rowid": rowid, "value": val, "needle": needle})
            return hits
    return cast(list[dict[str, Any]], _run_async(_run()))


def test_delete_me_scrubs_email_and_name_from_all_tables(client: TestClient, monkeypatch: Any) -> None:
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    from app.core.config import get_settings as _gs
    _gs.cache_clear()

    email = "zed@example.com"
    name = "Zed SecretName"
    password = "long-enough-password-123"

    # Register (creates session)
    r = client.post("/api/v1/auth/register", json={"name": name, "email": email, "password": password, "accept_terms": True})
    assert r.status_code == 201, r.text
    user = r.json()["user"]

    # logout
    s = client.get("/api/v1/auth/session")
    csrf = s.json()["csrf_token"]
    lo = client.post("/api/v1/auth/logout", headers=_headers(csrf))
    assert lo.status_code == 204

    # failed login (wrong password) -> creates audit row with target=email, user_id NULL
    bad = client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password-12345"})
    assert bad.status_code == 401

    # successful login
    ok = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert ok.status_code == 200
    s2 = client.get("/api/v1/auth/session")
    csrf2 = s2.json()["csrf_token"]

    # forgot password (endpoint may return 503 when email not enabled / 403 depending on auth state;
    # simulate the audit rows that request_password_reset would create, which store the email as target).
    _fp = client.post("/api/v1/auth/forgot-password", json={"email": email})
    async def _add_forgot_audit() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            # Simulate both cases the service creates.
            db.add(AuditLog(user_id=user["id"], action="password_reset_requested", target=email, ip="203.0.113.10", created_at="2026-01-01T00:00:00Z"))
            db.add(AuditLog(user_id=None, action="password_reset_requested", target=email, ip="203.0.113.11", created_at="2026-01-01T00:00:00Z"))
            await db.commit()
    _run_async(_add_forgot_audit())

    # password change
    cp = client.post(
        "/api/v1/me/password",
        json={"current_password": password, "new_password": "another-long-password-123"},
        headers=_headers(csrf2),
    )
    assert cp.status_code == 204
    # password change rotated csrf; get fresh session
    s3 = client.get("/api/v1/auth/session")
    csrf3 = s3.json()["csrf_token"]

    # create a second user whose data must remain untouched
    client_b = TestClient(client.app, headers={"Origin": "http://testserver"})
    email_b = "other@example.com"
    name_b = "Other Person"
    rb = client_b.post("/api/v1/auth/register", json={"name": name_b, "email": email_b, "password": password, "accept_terms": True})
    assert rb.status_code == 201
    sb = client_b.get("/api/v1/auth/session")
    csrf_b = sb.json()["csrf_token"]
    # give B some audit activity too
    client_b.post("/api/v1/auth/logout", headers=_headers(csrf_b))
    client_b.post("/api/v1/auth/login", json={"email": email_b, "password": password})

    # delete A
    dr = client.request("DELETE", "/api/v1/me", json={"password": "another-long-password-123"}, headers=_headers(csrf3))
    assert dr.status_code == 204, dr.text

    # full-text check: no email/name of A anywhere in any table
    hits = _full_text_search_tables([email, name])
    assert hits == [], hits

    # other user's email still present in audit rows (untouched) and B can still work
    hits_b = _full_text_search_tables([email_b])
    assert len(hits_b) > 0
    sb2 = client_b.get("/api/v1/auth/session")
    assert sb2.status_code == 200
    assert sb2.json()["user"]["email"] == email_b


def test_delete_me_report_generation_race_orphan_cleanup_removes_stray_pdf(client: TestClient) -> None:
    """Race: report file written to disk but DB row not present (or removed by user delete cascade).
    Startup orphan cleanup removes UUID-named PDFs not referenced in DB."""
    from app.modules.reports.storage import cleanup_orphan_report_files, new_report_file_name

    user, csrf = _register_and_login(client, email="delrace@example.com")
    project = _create_project(client, csrf, name="P", domain="race.example.com")
    _create_scan_row(project_id=project["id"], status="completed")

    # Simulate race: PDF exists on disk, but no DB report row (e.g. generation crashed before insert,
    # or deletion committed between file write and DB insert). Also create a .tmp leftover.
    stray_name = new_report_file_name()
    reports_dir = get_settings().reports_path
    reports_dir.mkdir(parents=True, exist_ok=True)
    stray_path = reports_dir / stray_name
    stray_path.write_bytes(b"%PDF-1.4 stray")
    stray_tmp = stray_path.with_suffix(".pdf.tmp")
    stray_tmp.write_bytes(b"partial")

    # Delete account (no report row exists for this scan).
    r = client.request(
        "DELETE",
        "/api/v1/me",
        json={"password": "long-enough-password-123"},
        headers=_headers(csrf),
    )
    assert r.status_code == 204

    # The stray file was not in DB, so account deletion didn't know about it.
    assert stray_path.exists()

    # Startup orphan cleanup removes it (and .tmp leftovers).
    from app.modules.reports.repository import list_report_file_names

    async def _known() -> set[str]:
        session_local = get_session_local()
        async with session_local() as db:
            return await list_report_file_names(db)

    known = _run_async(_known())
    removed = cleanup_orphan_report_files(get_settings().reports_path, known)
    assert removed >= 1
    assert not stray_path.exists()
    assert not stray_tmp.exists()
