from __future__ import annotations

import asyncio
from typing import Any, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import get_settings
from app.db.models import AuditLog
from app.db.session import get_session_local


def _register_and_login(
    client: TestClient,
    *,
    email: str,
    name: str = "User",
    password: str = "long-enough-password-123",
) -> tuple[dict[str, Any], str]:
    r = client.post(
        "/api/v1/auth/register",
        json={"name": name, "email": email, "password": password, "accept_terms": True},
    )
    if r.status_code == 201:
        s = client.get("/api/v1/auth/session")
        return cast(dict[str, Any], s.json()["user"]), cast(str, s.json()["csrf_token"])
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    s = client.get("/api/v1/auth/session")
    assert s.status_code == 200
    return cast(dict[str, Any], s.json()["user"]), cast(str, s.json()["csrf_token"])


def _auth_headers(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf, "Origin": "http://testserver", "Content-Type": "application/json"}


def _create_project(client: TestClient, csrf: str, *, name: str, domain: str) -> dict[str, Any]:
    r = client.post(
        "/api/v1/projects", json={"name": name, "domain": domain}, headers=_auth_headers(csrf)
    )
    assert r.status_code == 201, r.text
    return cast(dict[str, Any], r.json())


class _FakeResolver:
    def __init__(self, txt: list[str] | None = None, ips: list[str] | None = None):
        self._txt = txt or []
        self._ips = ips or ["93.184.216.34"]

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self._ips)

    async def resolve_txt(self, hostname: str) -> list[str]:
        return list(self._txt)


def _verify_project_dns(client: TestClient, csrf: str, project: dict[str, Any]) -> None:
    from app.modules.projects.router import get_verify_injectables

    token = project["verification_token"]
    resolver = _FakeResolver(txt=[f"cybershield-verify={token}"])
    app = cast(FastAPI, client.app)
    app.dependency_overrides[get_verify_injectables] = lambda: (resolver, None)
    try:
        r = client.post(
            f"/api/v1/projects/{project['id']}/verify",
            json={"method": "dns"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 200, r.text
        assert r.json()["verified"] is True
    finally:
        app.dependency_overrides.pop(get_verify_injectables, None)


def test_invalid_status_filter_returns_422(app_client: TestClient) -> None:
    _register_and_login(app_client, email="a@example.com")
    r = app_client.get("/api/v1/scans?status=bogus")
    assert r.status_code == 422, r.text
    body = r.json()
    assert body["error"]["code"] == "VALIDATION_ERROR"


def test_scan_list_filters_pagination_and_sort(app_client: TestClient) -> None:
    _, csrf = _register_and_login(app_client, email="a@example.com")
    p1 = _create_project(app_client, csrf, name="P1", domain="one.example.com")
    p2 = _create_project(app_client, csrf, name="P2", domain="two.example.com")
    _verify_project_dns(app_client, csrf, p1)
    _verify_project_dns(app_client, csrf, p2)

    r1 = app_client.post(
        "/api/v1/scans",
        json={"project_id": p1["id"], "path": "/", "authorized": True},
        headers=_auth_headers(csrf),
    )
    assert r1.status_code == 202
    s1 = r1.json()["id"]
    # cancel s1 so we can create another on same project
    c1 = app_client.post(f"/api/v1/scans/{s1}/cancel", headers=_auth_headers(csrf))
    assert c1.status_code == 202

    r2 = app_client.post(
        "/api/v1/scans",
        json={"project_id": p1["id"], "path": "/app", "authorized": True},
        headers=_auth_headers(csrf),
    )
    assert r2.status_code == 202
    s2 = r2.json()["id"]

    r3 = app_client.post(
        "/api/v1/scans",
        json={"project_id": p2["id"], "path": "/", "authorized": True},
        headers=_auth_headers(csrf),
    )
    assert r3.status_code == 202
    s3 = r3.json()["id"]

    # filter by project
    lp1 = app_client.get(f"/api/v1/scans?project_id={p1['id']}")
    assert lp1.status_code == 200
    ids_p1 = {i["id"] for i in lp1.json()["items"]}
    assert s1 in ids_p1 and s2 in ids_p1
    assert s3 not in ids_p1

    # filter by status
    cancelled = app_client.get("/api/v1/scans?status=cancelled")
    assert cancelled.status_code == 200
    ids_cancelled = {i["id"] for i in cancelled.json()["items"]}
    assert s1 in ids_cancelled
    assert s2 not in ids_cancelled

    queued = app_client.get("/api/v1/scans?status=queued")
    assert queued.status_code == 200
    ids_queued = {i["id"] for i in queued.json()["items"]}
    assert s2 in ids_queued and s3 in ids_queued
    assert s1 not in ids_queued

    # pagination
    page1 = app_client.get("/api/v1/scans?page=1&page_size=2&sort=-created_at")
    assert page1.status_code == 200
    b1 = page1.json()
    assert b1["page"] == 1
    assert b1["page_size"] == 2
    assert b1["total"] >= 3
    assert len(b1["items"]) == 2

    page2 = app_client.get("/api/v1/scans?page=2&page_size=2&sort=-created_at")
    assert page2.status_code == 200
    b2 = page2.json()
    assert b2["page"] == 2
    assert len(b2["items"]) >= 1
    ids1 = {i["id"] for i in b1["items"]}
    ids2 = {i["id"] for i in b2["items"]}
    assert ids1.isdisjoint(ids2)


def test_scan_detail_shape_and_ownership(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, csrf_a = _register_and_login(app_client, email="a@example.com")
    project = _create_project(app_client, csrf_a, name="P", domain="detail.example.com")
    _verify_project_dns(app_client, csrf_a, project)

    create = app_client.post(
        "/api/v1/scans",
        json={"project_id": project["id"], "path": "/", "authorized": True},
        headers=_auth_headers(csrf_a),
    )
    assert create.status_code == 202
    scan_id = create.json()["id"]

    detail = app_client.get(f"/api/v1/scans/{scan_id}")
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert body["id"] == scan_id
    assert body["project_id"] == project["id"]
    assert body["status"] == "queued"
    assert body["checks"] == []
    assert body["findings"] == []

    # ownership: user B gets 404
    app_client.post("/api/v1/auth/logout", headers=_auth_headers(csrf_a))
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    get_settings.cache_clear()
    _register_and_login(app_client, email="b@example.com")
    other = app_client.get(f"/api/v1/scans/{scan_id}")
    assert other.status_code == 404, other.text


def test_scan_start_rate_limit_http(app_client: TestClient) -> None:
    _, csrf = _register_and_login(app_client, email="a@example.com")
    project = _create_project(app_client, csrf, name="P", domain="ratelimit.example.com")
    _verify_project_dns(app_client, csrf, project)

    # Exhaust the 10/hour limit by creating scans and cancelling them to allow next create.
    # Each POST /scans counts toward rate limit.
    created: list[str] = []
    for i in range(10):
        r = app_client.post(
            "/api/v1/scans",
            json={"project_id": project["id"], "path": "/", "authorized": True},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 202, (i, r.text)
        scan_id = r.json()["id"]
        created.append(scan_id)
        c = app_client.post(f"/api/v1/scans/{scan_id}/cancel", headers=_auth_headers(csrf))
        assert c.status_code == 202, (i, c.text)

    r11 = app_client.post(
        "/api/v1/scans",
        json={"project_id": project["id"], "path": "/", "authorized": True},
        headers=_auth_headers(csrf),
    )
    assert r11.status_code == 429, r11.text
    body = r11.json()
    assert body["error"]["code"] == "RATE_LIMITED"
    assert r11.headers.get("Retry-After")


def test_audit_log_for_scan_start_and_cancel(app_client: TestClient) -> None:
    _, csrf = _register_and_login(app_client, email="a@example.com")
    project = _create_project(app_client, csrf, name="P", domain="audit.example.com")
    _verify_project_dns(app_client, csrf, project)

    create = app_client.post(
        "/api/v1/scans",
        json={"project_id": project["id"], "path": "/", "authorized": True},
        headers=_auth_headers(csrf),
    )
    assert create.status_code == 202
    scan_id = create.json()["id"]

    cancel = app_client.post(f"/api/v1/scans/{scan_id}/cancel", headers=_auth_headers(csrf))
    assert cancel.status_code == 202

    async def _read_audit() -> list[tuple[str, str | None]]:
        async with get_session_local()() as db:
            rows = (await db.execute(select(AuditLog.action, AuditLog.target))).all()
            return [(str(a), str(t) if t is not None else None) for a, t in rows]

    rows = asyncio.run(_read_audit())
    actions = {(a, t) for a, t in rows}
    assert ("scan.start", scan_id) in actions
    assert ("scan.cancel", scan_id) in actions
