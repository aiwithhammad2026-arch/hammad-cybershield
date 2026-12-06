from __future__ import annotations

import os
import re
import subprocess
import sys
import zlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.db.models import utc_now_iso


def _register(client: TestClient, email: str, name: str = "User") -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={"name": name, "email": email, "password": "long-enough-password-1", "accept_terms": True},
    )
    assert resp.status_code == 201, resp.text
    session = client.get("/api/v1/auth/session")
    assert session.status_code == 200
    token = session.json()["csrf_token"]
    assert token
    return {"X-CSRF-Token": token}


def _login(client: TestClient, email: str, password: str = "long-enough-password-1") -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    session = client.get("/api/v1/auth/session")
    token = session.json()["csrf_token"]
    return {"X-CSRF-Token": token}


def _create_project(client: TestClient, headers: dict[str, str], name: str, domain: str) -> dict[str, object]:
    resp = client.post("/api/v1/projects", json={"name": name, "domain": domain}, headers=headers)
    assert resp.status_code == 201
    data: dict[str, object] = resp.json()
    return data


def _pdf_strings(pdf: bytes) -> str:
    import base64
    out: list[str] = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf, re.S):
        raw = m.group(1).strip(b"\r\n")
        data = raw
        # try ASCII85 + flate (ReportLab common)
        for candidate in [raw, raw.rstrip(b"~>")]:
            try:
                data = zlib.decompress(base64.a85decode(candidate, adobe=False))
                break
            except Exception:  # noqa: S110
                pass
            try:
                data = zlib.decompress(base64.a85decode(candidate, adobe=True))
                break
            except Exception:  # noqa: S110
                pass
        else:
            try:
                data = zlib.decompress(raw)
            except Exception:
                data = raw
        out.append(data.decode("latin-1", errors="ignore"))
        for s in re.findall(rb"\((?:\\.|[^\\)])*\)", data):
            try:
                out.append(s.decode("latin-1", errors="ignore"))
            except Exception:  # noqa: S112
                continue
    out.append(pdf.decode("latin-1", errors="ignore"))
    return "\n".join(out)


def _seed_completed_scan_with_hostile_finding(*, project_id: str, domain: str) -> str:
    import sqlite3
    from uuid import uuid4

    db_path = get_settings().database_path
    assert db_path is not None
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA foreign_keys=ON")
    now = utc_now_iso()
    scan_id = str(uuid4())
    con.execute(
        "INSERT INTO scans(id,project_id,path,status,progress,cancel_requested,authorized_at,error_code,created_at,started_at,heartbeat_at,finished_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (scan_id, project_id, "/?token=secret#frag", "completed", 100, 0, now, None, now, now, now, now),
    )
    for check_id, outcome in [
        ("TLS-001", "passed"), ("TLS-002", "passed"), ("TLS-003", "passed"),
        ("HDR-001", "failed"), ("HDR-002", "passed"), ("HDR-003", "passed"),
        ("HDR-004", "passed"), ("HDR-005", "passed"),
        ("CKE-001", "passed"), ("CKE-002", "passed"), ("CKE-003", "passed"),
        ("INF-001", "passed"), ("INF-002", "skipped"),
    ]:
        con.execute("INSERT INTO scan_checks(scan_id,check_id,outcome) VALUES (?,?,?)", (scan_id, check_id, outcome))
    hostile = "<para>&</para><b>x</b> " + ("A" * 20000) + " ðŸ˜€ Ù…Ø±Ø­Ø¨Ø§ \x00\u202e"
    row = con.execute(
        "SELECT id FROM findings WHERE project_id=? AND check_id=? AND endpoint=? AND subject=?",
        (project_id, "HDR-001", f"https://{domain}/?token=secret", "Strict-Transport-Security"),
    ).fetchone()
    if row:
        finding_id = str(row[0])
        con.execute("UPDATE findings SET last_seen_at=? WHERE id=?", (now, finding_id))
    else:
        finding_id = str(uuid4())
        con.execute(
            "INSERT INTO findings(id,project_id,check_id,endpoint,subject,category,severity,confidence,status,status_reason,first_seen_at,last_seen_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (finding_id, project_id, "HDR-001", f"https://{domain}/?token=secret", "Strict-Transport-Security", "headers", "high", "high", "open", None, now, now),
        )
    con.execute(
        "INSERT OR REPLACE INTO finding_occurrences(finding_id,scan_id,evidence) VALUES (?,?,?)",
        (finding_id, scan_id, hostile),
    )
    con.commit()
    con.close()
    return scan_id


def _seed_incomplete_scan(*, project_id: str) -> str:
    import sqlite3
    from uuid import uuid4

    db_path = get_settings().database_path
    assert db_path is not None
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA foreign_keys=ON")
    now = utc_now_iso()
    scan_id = str(uuid4())
    con.execute(
        "INSERT INTO scans(id,project_id,path,status,progress,cancel_requested,authorized_at,error_code,created_at,started_at,heartbeat_at,finished_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (scan_id, project_id, "/", "queued", 0, 0, now, None, now, None, None, None),
    )
    con.commit()
    con.close()
    return scan_id


def test_create_report_pdf_escapes_hostile_evidence_and_has_safe_download() -> None:
    from app.modules.reports.pdf import build_report_pdf

    hostile_snapshot = {
        "project": {"id": "p", "name": "<script>x</script>", "domain": "example.com"},
        "scan": {"id": "s", "path": "/", "status": "completed", "created_at": "2026-01-01T00:00:00Z", "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:01Z"},
        "checks": [{"check_id": "HDR-001", "outcome": "failed"}, {"check_id": "TLS-001", "outcome": "passed"}],
        "severity_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
        "findings": [{"check_id": "HDR-001", "title": "<b>Bad</b>", "category": "headers", "severity": "high", "confidence": "high", "status": "open", "endpoint": "https://example.com/", "subject": "Strict-Transport-Security", "remediation": "Do X & Y <z>", "evidence": "<para>&</para><b>x</b> " + ("A" * 20000) + " 😀 مرحبا \x00\u202e"}],
        "created_at": "2026-01-01T00:00:01Z",
    }
    pdf_bytes = build_report_pdf(hostile_snapshot)
    assert pdf_bytes.startswith(b"%PDF")
    assert b"/JavaScript" not in pdf_bytes
    assert b"<script" not in pdf_bytes.lower()
    assert b"<para>" not in pdf_bytes.lower()
    text = _pdf_strings(pdf_bytes)
    assert "<para>" not in text
    assert "<script" not in text.lower()
    # no secrets
    assert "token=secret" not in text.lower()
    assert "cookie:" not in text.lower()
    assert "authorization:" not in text.lower()


def test_reports_endpoints_require_auth(client: TestClient) -> None:
    anon = TestClient(client.app, raise_server_exceptions=False, headers={"Origin": "http://testserver"})
    cases = [
        ("GET", "/api/v1/reports"),
        ("POST", "/api/v1/reports"),
        ("GET", "/api/v1/reports/00000000-0000-0000-0000-000000000000"),
        ("GET", "/api/v1/reports/00000000-0000-0000-0000-000000000000/download"),
        ("DELETE", "/api/v1/reports/00000000-0000-0000-0000-000000000000"),
    ]
    for method, path in cases:
        if method == "POST":
            resp = anon.post(path, json={"scan_id": "00000000-0000-0000-0000-000000000000"})
        else:
            resp = anon.request(method, path)
        assert resp.status_code == 401, (method, path, resp.status_code, resp.text)
        body = resp.json()
        assert body["error"]["code"] == "NOT_SIGNED_IN", (method, path, body)
        assert "message" in body["error"]


def test_report_ownership_404(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    headers_a = _register(client, "a@example.com", "A")
    project = _create_project(client, headers_a, "Aproj", "a.example.com")
    scan_id = _seed_completed_scan_with_hostile_finding(project_id=str(project["id"]), domain="a.example.com")
    created = client.post("/api/v1/reports", json={"scan_id": scan_id}, headers=headers_a)
    assert created.status_code == 201
    rid = created.json()["id"]

    # register second user in a fresh client context
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    get_settings.cache_clear()
    client.cookies.clear()
    headers_b = _register(client, "b@example.com", "B")
    for method, path in [("GET", f"/api/v1/reports/{rid}"), ("GET", f"/api/v1/reports/{rid}/download"), ("DELETE", f"/api/v1/reports/{rid}")]:
        r = client.request(method, path, headers=headers_b)
        assert r.status_code == 404

    r = client.post("/api/v1/reports", json={"scan_id": scan_id}, headers=headers_b)
    assert r.status_code == 404


def test_report_requires_completed_scan(client: TestClient) -> None:
    headers = _register(client, "pending@example.com")
    project = _create_project(client, headers, "P", "pending.example.com")
    scan_id = _seed_incomplete_scan(project_id=str(project["id"]))
    resp = client.post("/api/v1/reports", json={"scan_id": scan_id}, headers=headers)
    assert resp.status_code == 409
    assert resp.json()["error"]["code"] == "SCAN_NOT_COMPLETED"


def test_report_rate_limit(client: TestClient) -> None:
    headers = _register(client, "rate@example.com")
    project = _create_project(client, headers, "R", "rate.example.com")
    for _ in range(10):
        scan_id = _seed_completed_scan_with_hostile_finding(project_id=str(project["id"]), domain="rate.example.com")
        resp = client.post("/api/v1/reports", json={"scan_id": scan_id}, headers=headers)
        assert resp.status_code == 201, resp.text
    scan_id = _seed_completed_scan_with_hostile_finding(project_id=str(project["id"]), domain="rate.example.com")
    resp = client.post("/api/v1/reports", json={"scan_id": scan_id}, headers=headers)
    assert resp.status_code == 429
    assert resp.json()["error"]["code"] == "RATE_LIMITED"
    assert resp.headers.get("Retry-After")


def test_delete_report_removes_file(client: TestClient) -> None:
    headers = _register(client, "del@example.com")
    project = _create_project(client, headers, "Del", "del.example.com")
    scan_id = _seed_completed_scan_with_hostile_finding(project_id=str(project["id"]), domain="del.example.com")
    created = client.post("/api/v1/reports", json={"scan_id": scan_id}, headers=headers)
    assert created.status_code == 201
    rid = created.json()["id"]
    file_name = created.json()["file_name"]
    reports_dir = get_settings().reports_path
    path = reports_dir / file_name
    assert path.exists()

    deleted = client.delete(f"/api/v1/reports/{rid}", headers=headers)
    assert deleted.status_code == 204
    assert not path.exists()
    dl = client.get(f"/api/v1/reports/{rid}/download", headers=headers)
    assert dl.status_code == 404


def test_project_delete_removes_report_files(client: TestClient) -> None:
    headers = _register(client, "projdel@example.com")
    project = _create_project(client, headers, "PDel", "projdel.example.com")
    scan_id = _seed_completed_scan_with_hostile_finding(project_id=str(project["id"]), domain="projdel.example.com")
    created = client.post("/api/v1/reports", json={"scan_id": scan_id}, headers=headers)
    assert created.status_code == 201
    file_name = created.json()["file_name"]
    reports_dir = get_settings().reports_path
    path = reports_dir / file_name
    assert path.exists()

    resp = client.delete(f"/api/v1/projects/{str(project['id'])}", headers=headers)
    assert resp.status_code == 204
    assert not path.exists()


def test_report_download_via_api_returns_pdf(client: TestClient) -> None:
    headers = _register(client, "dl@example.com", "Downloader")
    project = _create_project(client, headers, "DL", "dl.example.com")
    scan_id = _seed_completed_scan_with_hostile_finding(project_id=str(project["id"]), domain="dl.example.com")

    created = client.post("/api/v1/reports", json={"scan_id": scan_id}, headers=headers)
    assert created.status_code == 201, created.text
    body = created.json()
    report_id = body["id"]
    file_name = body["file_name"]

    dl = client.get(f"/api/v1/reports/{report_id}/download", headers=headers)
    assert dl.status_code == 200
    assert dl.headers["content-type"].startswith("application/pdf")
    cd = dl.headers.get("content-disposition", "")
    assert "attachment" in cd.lower()
    assert file_name in cd
    assert dl.headers.get("x-content-type-options") == "nosniff"
    assert dl.headers.get("cache-control") == "no-store"
    assert dl.content.startswith(b"%PDF")


def test_download_missing_file_returns_404(client: TestClient) -> None:
    headers = _register(client, "missing@example.com")
    project = _create_project(client, headers, "Miss", "missing.example.com")
    scan_id = _seed_completed_scan_with_hostile_finding(project_id=str(project["id"]), domain="missing.example.com")
    created = client.post("/api/v1/reports", json={"scan_id": scan_id}, headers=headers)
    assert created.status_code == 201
    rid = created.json()["id"]
    file_name = created.json()["file_name"]
    path = get_settings().reports_path / file_name
    assert path.exists()
    path.unlink()

    dl = client.get(f"/api/v1/reports/{rid}/download", headers=headers)
    assert dl.status_code == 404


def test_orphan_cleanup_removes_unknown_files(tmp_path: Path) -> None:
    from app.modules.reports.storage import cleanup_orphan_report_files

    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    known = reports_dir / "known.pdf"
    known.write_bytes(b"%PDF-1.4 test")
    orphan = reports_dir / "orphan.pdf"
    orphan.write_bytes(b"%PDF-1.4 orphan")
    (reports_dir / "note.txt").write_text("ignore")
    removed = cleanup_orphan_report_files(reports_dir, {"known.pdf"})
    assert removed == 1
    assert known.exists()
    assert not orphan.exists()
    assert (reports_dir / "note.txt").exists()


def test_body_size_middleware_forwards_disconnect_to_file_response(tmp_path: Path) -> None:
    import asyncio
    from typing import Any

    from starlette.responses import FileResponse

    from app.main import BodySizeLimitMiddleware

    pdf = tmp_path / "r.pdf"
    pdf.write_bytes(b"%PDF-1.4 test\n%%EOF\n")

    async def file_app(scope: Any, receive: Any, send: Any) -> None:
        response = FileResponse(str(pdf), media_type="application/pdf", filename="r.pdf")
        await response(scope, receive, send)

    app = BodySizeLimitMiddleware(file_app)
    messages: list[dict[str, Any]] = [
        {"type": "http.request", "body": b"", "more_body": False},
        {"type": "http.disconnect"},
    ]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    async def send(message: Any) -> None:
        sent.append(message)

    scope: dict[str, Any] = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "path": "/dl",
        "raw_path": b"/dl",
        "headers": [(b"host", b"testserver")],
        "query_string": b"",
        "server": ("testserver", 80),
        "client": ("testclient", 50000),
        "scheme": "http",
    }

    asyncio.run(asyncio.wait_for(app(scope, receive, send), timeout=5))
    assert any(m.get("type") == "http.response.start" and m.get("status") == 200 for m in sent)



def test_body_size_middleware_rejects_oversized_body() -> None:
    import asyncio
    from typing import Any

    from app.main import BodySizeLimitMiddleware

    async def inner_app(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    app = BodySizeLimitMiddleware(inner_app, max_bytes=5)
    messages: list[dict[str, Any]] = [
        {"type": "http.request", "body": b"123456", "more_body": False},
    ]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    async def send(message: Any) -> None:
        sent.append(message)

    scope: dict[str, Any] = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "path": "/x",
        "raw_path": b"/x",
        "headers": [(b"host", b"testserver"), (b"content-length", b"6")],
        "query_string": b"",
        "server": ("testserver", 80),
        "client": ("testclient", 50000),
        "scheme": "http",
    }

    asyncio.run(asyncio.wait_for(app(scope, receive, send), timeout=5))
    start = next(m for m in sent if m["type"] == "http.response.start")
    assert start["status"] == 413


def test_migration_0006_downgrade(tmp_path: Path) -> None:
    db = tmp_path / "mig.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite+pysqlite:///{db.as_posix()}"
    env["APP_ENV"] = "test"
    env["SECRET_KEY"] = "test-secret-key"
    env["APP_URL"] = "http://testserver"
    env["ALLOWED_HOSTS"] = "testserver,localhost,127.0.0.1"
    root = Path(__file__).resolve().parents[1]
    py = sys.executable
    subprocess.run([py, "-m", "alembic", "upgrade", "head"], cwd=root, env=env, check=True, capture_output=True, text=True)
    con = __import__("sqlite3").connect(db)
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "reports" in tables
    assert "notifications" in tables
    con.close()
    subprocess.run([py, "-m", "alembic", "downgrade", "0005_phase7_findings_indexes"], cwd=root, env=env, check=True, capture_output=True, text=True)
    con = __import__("sqlite3").connect(db)
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "reports" not in tables
    assert "notifications" not in tables
    con.close()
