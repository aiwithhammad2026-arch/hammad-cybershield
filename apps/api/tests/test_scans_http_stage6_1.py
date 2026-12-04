from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import Any, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import get_settings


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


def _verify_project_dns(client: TestClient, csrf: str, project: dict[str, Any]) -> dict[str, Any]:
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
        body = cast(dict[str, Any], r.json())
        assert body["verified"] is True
        return body
    finally:
        app.dependency_overrides.pop(get_verify_injectables, None)


class _FakeResolver:
    def __init__(self, txt: list[str] | None = None, ips: list[str] | None = None):
        self._txt = txt or []
        self._ips = ips or ["93.184.216.34"]

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self._ips)

    async def resolve_txt(self, hostname: str) -> list[str]:
        return list(self._txt)


def _enable_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    get_settings.cache_clear()


def test_cancel_queued_scan_returns_202_and_cancelled(app_client: TestClient) -> None:
    _, csrf = _register_and_login(app_client, email="a@example.com")
    project = _create_project(app_client, csrf, name="P", domain="queued.example.com")
    _verify_project_dns(app_client, csrf, project)

    create = app_client.post(
        "/api/v1/scans",
        json={"project_id": project["id"], "path": "/", "authorized": True},
        headers=_auth_headers(csrf),
    )
    assert create.status_code == 202, create.text
    scan_id = create.json()["id"]
    assert create.json()["status"] == "queued"

    cancel = app_client.post(f"/api/v1/scans/{scan_id}/cancel", headers=_auth_headers(csrf))
    assert cancel.status_code == 202, cancel.text
    body = cancel.json()
    assert body["status"] == "cancelled"
    assert body["cancel_requested"] is True
    assert body["finished_at"] is not None

    get = app_client.get(f"/api/v1/scans/{scan_id}")
    assert get.status_code == 200
    assert get.json()["status"] == "cancelled"


def test_cancel_running_finished_and_other_user(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, csrf_a = _register_and_login(app_client, email="a@example.com")
    project = _create_project(app_client, csrf_a, name="P", domain="run.example.com")
    _verify_project_dns(app_client, csrf_a, project)

    # running scan: create then force status to running in DB
    create = app_client.post(
        "/api/v1/scans",
        json={"project_id": project["id"], "path": "/", "authorized": True},
        headers=_auth_headers(csrf_a),
    )
    assert create.status_code == 202
    scan_id = create.json()["id"]

    from sqlalchemy import text

    from app.db.session import get_session_local

    async def _set_running() -> None:
        async with get_session_local()() as db:
            await db.execute(
                text(
                    "UPDATE scans SET status='running', heartbeat_at=created_at, started_at=created_at WHERE id=:id"
                ),
                {"id": scan_id},
            )
            await db.commit()

    asyncio.run(_set_running())

    cancel_running = app_client.post(
        f"/api/v1/scans/{scan_id}/cancel", headers=_auth_headers(csrf_a)
    )
    assert cancel_running.status_code == 202, cancel_running.text
    assert cancel_running.json()["cancel_requested"] is True

    async def _set_finished(status: str) -> str:
        async with get_session_local()() as db:
            await db.execute(
                text("UPDATE scans SET status=:s, finished_at=created_at WHERE id=:id"),
                {"s": status, "id": scan_id},
            )
            await db.commit()
        return status

    for status in ("completed", "failed", "cancelled"):
        asyncio.run(_set_finished(status))
        r = app_client.post(f"/api/v1/scans/{scan_id}/cancel", headers=_auth_headers(csrf_a))
        assert r.status_code == 202, (status, r.text)
        assert r.json()["status"] == status

    # other user gets 404
    app_client.post("/api/v1/auth/logout", headers=_auth_headers(csrf_a))
    _enable_registration(monkeypatch)
    _, csrf_b = _register_and_login(app_client, email="b@example.com")
    r = app_client.post(f"/api/v1/scans/{scan_id}/cancel", headers=_auth_headers(csrf_b))
    assert r.status_code == 404, r.text
    r2 = app_client.get(f"/api/v1/scans/{scan_id}", headers=_auth_headers(csrf_b))
    assert r2.status_code == 404, r2.text


def test_user_cannot_start_scan_on_other_users_project(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, csrf_a = _register_and_login(app_client, email="a@example.com")
    project = _create_project(app_client, csrf_a, name="A", domain="a.example.com")
    _verify_project_dns(app_client, csrf_a, project)

    app_client.post("/api/v1/auth/logout", headers=_auth_headers(csrf_a))
    _enable_registration(monkeypatch)
    _, csrf_b = _register_and_login(app_client, email="b@example.com")

    r = app_client.post(
        "/api/v1/scans",
        json={"project_id": project["id"], "path": "/", "authorized": True},
        headers=_auth_headers(csrf_b),
    )
    assert r.status_code == 404, r.text


def test_list_scans_shows_only_own(app_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _, csrf_a = _register_and_login(app_client, email="a@example.com")
    project_a = _create_project(app_client, csrf_a, name="A", domain="lista.example.com")
    _verify_project_dns(app_client, csrf_a, project_a)
    r1 = app_client.post(
        "/api/v1/scans",
        json={"project_id": project_a["id"], "path": "/", "authorized": True},
        headers=_auth_headers(csrf_a),
    )
    assert r1.status_code == 202

    la = app_client.get("/api/v1/scans", headers=_auth_headers(csrf_a))
    assert la.status_code == 200
    ida = {i["id"] for i in la.json()["items"]}
    assert r1.json()["id"] in ida

    app_client.post("/api/v1/auth/logout", headers=_auth_headers(csrf_a))
    _enable_registration(monkeypatch)
    _, csrf_b = _register_and_login(app_client, email="b@example.com")
    project_b = _create_project(app_client, csrf_b, name="B", domain="listb.example.com")
    _verify_project_dns(app_client, csrf_b, project_b)
    r2 = app_client.post(
        "/api/v1/scans",
        json={"project_id": project_b["id"], "path": "/", "authorized": True},
        headers=_auth_headers(csrf_b),
    )
    assert r2.status_code == 202

    lb = app_client.get("/api/v1/scans", headers=_auth_headers(csrf_b))
    assert lb.status_code == 200
    idb = {i["id"] for i in lb.json()["items"]}
    assert r2.json()["id"] in idb
    assert r1.json()["id"] not in idb


def test_parallel_scan_create_one_202_rest_409(app_client: TestClient) -> None:
    _, csrf = _register_and_login(app_client, email="a@example.com")
    project = _create_project(app_client, csrf, name="P", domain="race.example.com")
    _verify_project_dns(app_client, csrf, project)

    headers = _auth_headers(csrf)
    payload = {"project_id": project["id"], "path": "/", "authorized": True}

    # Use threads to issue 8 concurrent requests against the same TestClient/app
    def _post() -> int:
        r = app_client.post("/api/v1/scans", json=payload, headers=headers)
        return r.status_code

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda _: _post(), range(8)))

    assert results.count(202) == 1, results
    assert results.count(409) == 7, results
    # check error code on 409s
    # We can't see bodies from above; do a separate check by trying one more
    r = app_client.post("/api/v1/scans", json=payload, headers=headers)
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "SCAN_ALREADY_ACTIVE"
