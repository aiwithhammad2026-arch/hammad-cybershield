from __future__ import annotations

import asyncio
from typing import Any, cast

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import User
from app.db.session import get_session_local


def _register_and_login(
    client: TestClient, *, email: str, name: str = "User"
) -> tuple[dict[str, Any], str]:
    r = client.post(
        "/api/v1/auth/register",
        json={
            "name": name,
            "email": email,
            "password": "long-enough-password-123",
            "accept_terms": True,
        },
    )
    assert r.status_code == 201, r.text
    s = client.get("/api/v1/auth/session")
    assert s.status_code == 200
    body = s.json()
    return cast(dict[str, Any], body["user"]), cast(str, body["csrf_token"])


def _auth_headers(csrf: str) -> dict[str, str]:
    return {
        "X-CSRF-Token": csrf,
        "Origin": "http://testserver",
        "Content-Type": "application/json",
    }


def _create_project(client: TestClient, csrf: str, *, name: str, domain: str) -> dict[str, Any]:
    r = client.post(
        "/api/v1/projects",
        json={"name": name, "domain": domain},
        headers=_auth_headers(csrf),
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


def _seed_scan(
    client: TestClient, csrf: str, project: dict[str, Any], *, path: str = "/"
) -> dict[str, Any]:
    r = client.post(
        "/api/v1/scans",
        json={"project_id": project["id"], "path": path, "authorized": True},
        headers=_auth_headers(csrf),
    )
    assert r.status_code == 202, r.text
    return cast(dict[str, Any], r.json())


def _run_worker_once(*, hooks: Any = None) -> None:
    from app.modules.scans.worker import worker_loop

    asyncio.run(worker_loop(once=True, hooks=hooks))


def _make_hooks(
    *,
    header_overrides: dict[str, str] | None = None,
    verify_token: str | None = None,
    resolver_ips: list[str] | None = None,
) -> Any:
    from app.scanner.engine import ScanRunHooks

    txt = [f"cybershield-verify={verify_token}"] if verify_token else []
    resolver = _FakeResolver(ips=resolver_ips or ["93.184.216.34"], txt=txt)
    # transport_factory not used because tests patch SafeClient.fetch_url; keep a harmless one.
    return ScanRunHooks(resolver=resolver)


def _patch_fetch(monkeypatch: Any, *, header_overrides: dict[str, str] | None = None) -> None:
    import httpx2

    from app.scanner.client import SafeClient, SafeResponse

    hdrs: dict[str, str] = {
        "content-type": "text/html; charset=utf-8",
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "content-security-policy": "default-src 'self'",
    }
    if header_overrides:
        # allow explicit removal by setting empty string
        for k, v in header_overrides.items():
            if v == "":
                hdrs.pop(k, None)
            else:
                hdrs[k] = v

    async def fake_fetch_url(self: Any, url: str, *, follow_redirects: bool = True) -> SafeResponse:
        # TLS-003 checks plain HTTP redirect
        if url.startswith("http://"):
            return SafeResponse(
                status_code=301,
                headers=httpx2.Headers({"location": url.replace("http://", "https://", 1), "content-type": "text/html"}),
                url=url,
                text="",
                content=b"",
                redirect_url=url.replace("http://", "https://", 1),
            )
        # security.txt probes
        if "/.well-known/security.txt" in url or url.rstrip("/").endswith("/security.txt"):
            return SafeResponse(
                status_code=404,
                headers=httpx2.Headers({"content-type": "text/plain"}),
                url=url,
                text="not found",
                content=b"not found",
            )
        # main page / other https fetches
        return SafeResponse(
            status_code=200,
            headers=httpx2.Headers(hdrs),
            url=url,
            text="<html>ok</html>",
            content=b"<html>ok</html>",
        )

    monkeypatch.setattr(SafeClient, "fetch_url", fake_fetch_url)


def _patch_tls(
    monkeypatch: Any,
    *,
    days_remaining: int = 999,
    ok: bool = True,
    error_category: str | None = None,
) -> None:
    from app.scanner.client import SafeClient

    class _FakeTLS:
        not_after = "2099-01-01T00:00:00+00:00"
        protocol_version = "TLSv1.3"
        cipher_name = "TLS_AES_256_GCM_SHA384"
        cipher_bits = 256
        san_names = ["example.com"]
        subject_cn = "example.com"
        issuer = "Test CA"

        def __init__(self) -> None:
            self.days_remaining = days_remaining
            self.days_left = days_remaining
            self.ok = ok
            self.error_category = error_category

    async def fake_probe_tls(self: Any, hostname: str) -> Any:
        return _FakeTLS()

    monkeypatch.setattr(SafeClient, "probe_tls", fake_probe_tls)


def _notifications(client: TestClient) -> list[dict[str, Any]]:
    r = client.get("/api/v1/notifications")
    assert r.status_code == 200, r.text
    return cast(list[dict[str, Any]], r.json()["items"])


def _set_user_flags(*, email: str, notify_scan: int | None = None, notify_findings: int | None = None) -> None:
    async def _run() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            row = (await db.execute(select(User).where(User.email == email))).scalar_one()
            if notify_scan is not None:
                row.notify_scan = notify_scan
            if notify_findings is not None:
                row.notify_findings = notify_findings
            await db.commit()

    asyncio.run(_run())


def test_notifications_endpoints_require_auth(client: TestClient) -> None:
    anon = TestClient(client.app, raise_server_exceptions=False, headers={"Origin": "http://testserver"})
    cases = [
        ("GET", "/api/v1/notifications"),
        ("GET", "/api/v1/notifications/unread-count"),
        ("PATCH", "/api/v1/notifications/00000000-0000-0000-0000-000000000000/read"),
        ("POST", "/api/v1/notifications/read-all"),
    ]
    for method, path in cases:
        if method == "PATCH":
            resp = anon.patch(path, json={"read": True})
        elif method == "POST":
            resp = anon.post(path)
        else:
            resp = anon.get(path)
        assert resp.status_code == 401, (method, path, resp.status_code, resp.text)
        body = resp.json()
        assert body["error"]["code"] == "NOT_SIGNED_IN", (method, path, body)


def test_scan_completed_creates_notification_with_safe_payload(
    client: TestClient, monkeypatch: Any
) -> None:
    _patch_tls(monkeypatch)
    _patch_fetch(monkeypatch)
    _user, csrf = _register_and_login(client, email="n1@example.com")
    project = _create_project(client, csrf, name="P1", domain="example.com")
    _verify_project_dns(client, csrf, project)
    scan = _seed_scan(client, csrf, project)
    _run_worker_once(hooks=_make_hooks(verify_token=project["verification_token"]))

    items = _notifications(client)
    types = [n["type"] for n in items]
    assert "scan_completed" in types
    completed = next(n for n in items if n["type"] == "scan_completed")
    payload = completed["payload"]
    assert payload["scan_id"] == scan["id"]
    assert payload["project_id"] == project["id"]
    assert payload["status"] == "completed"
    # no scanned text / secrets / urls with query strings
    text = str(payload).lower()
    assert "cookie" not in text
    assert "authorization" not in text
    assert "?" not in text
    assert "http://" not in text
    assert "https://" not in text


def test_scan_failed_creates_notification(client: TestClient, monkeypatch: Any) -> None:
    _patch_tls(monkeypatch)
    _patch_fetch(monkeypatch)
    _user, csrf = _register_and_login(client, email="nfail@example.com")
    project = _create_project(client, csrf, name="P1", domain="example.com")
    _verify_project_dns(client, csrf, project)
    scan = _seed_scan(client, csrf, project)
    # Reverify during scan must fail (no matching TXT token).
    _run_worker_once(hooks=_make_hooks(verify_token=None))

    items = _notifications(client)
    types = [n["type"] for n in items]
    assert "scan_failed" in types
    assert "scan_completed" not in types
    failed = next(n for n in items if n["type"] == "scan_failed")
    assert failed["payload"]["scan_id"] == scan["id"]
    assert failed["payload"]["project_id"] == project["id"]
    assert failed["payload"]["status"] == "failed"


def test_new_findings_only_critical_high_created_or_reopened(
    client: TestClient, monkeypatch: Any
) -> None:
    # Expired cert => TLS-001 fails (high). This is a critical/high finding.
    _patch_tls(monkeypatch, ok=False, error_category="expired")
    _patch_fetch(monkeypatch)
    _user, csrf = _register_and_login(client, email="nfind@example.com")
    project = _create_project(client, csrf, name="P1", domain="example.com")
    _verify_project_dns(client, csrf, project)

    scan = _seed_scan(client, csrf, project)
    _run_worker_once(hooks=_make_hooks(verify_token=project["verification_token"]))

    items = _notifications(client)
    new_findings = [n for n in items if n["type"] == "new_findings"]
    assert len(new_findings) == 1, items
    payload = new_findings[0]["payload"]
    assert payload["scan_id"] == scan["id"]
    assert payload["project_id"] == project["id"]
    # HDR-001 is high severity; others are medium/info - only high/critical counted
    assert payload["critical_count"] >= 0
    assert payload["high_count"] >= 1
    assert payload["new_findings_count"] == payload["critical_count"] + payload["high_count"]
    # must not include low/medium-only counts as new_findings
    assert payload["new_findings_count"] >= 1


def test_no_notification_for_cancelled_scan(client: TestClient, monkeypatch: Any) -> None:
    _patch_tls(monkeypatch)
    _patch_fetch(monkeypatch)
    _user, csrf = _register_and_login(client, email="ncancel@example.com")
    project = _create_project(client, csrf, name="P1", domain="example.com")
    _verify_project_dns(client, csrf, project)
    scan = _seed_scan(client, csrf, project)
    # cancel before worker runs
    r = client.post(f"/api/v1/scans/{scan['id']}/cancel", headers=_auth_headers(csrf))
    assert r.status_code == 202, r.text
    _run_worker_once(hooks=_make_hooks(verify_token=project["verification_token"]))

    items = _notifications(client)
    assert items == []


def test_notification_dedupe_per_scan_and_type(client: TestClient, monkeypatch: Any) -> None:
    _patch_tls(monkeypatch)
    _patch_fetch(monkeypatch)
    _user, csrf = _register_and_login(client, email="ndupe@example.com")
    project = _create_project(client, csrf, name="P1", domain="example.com")
    _verify_project_dns(client, csrf, project)
    scan = _seed_scan(client, csrf, project)
    _run_worker_once(hooks=_make_hooks(verify_token=project["verification_token"]))

    items1 = _notifications(client)
    assert len([n for n in items1 if n["type"] == "scan_completed"]) == 1

    # call best-effort creation again (simulates repeated finalization)
    from app.modules.notifications.service import create_scan_notifications_best_effort

    async def _run() -> None:
        session_local = get_session_local()
        await create_scan_notifications_best_effort(
            session_local,
            scan_id=scan["id"],
            project_id=project["id"],
            owner_id=_user["id"],
            status="completed",
            new_critical=0,
            new_high=0,
            reopened_critical=0,
            reopened_high=0,
        )

    asyncio.run(_run())
    asyncio.run(_run())

    items2 = _notifications(client)
    assert len([n for n in items2 if n["type"] == "scan_completed"]) == 1


def test_notification_flags_respected(client: TestClient, monkeypatch: Any) -> None:
    _patch_tls(monkeypatch)
    _patch_fetch(
        monkeypatch,
        header_overrides={
            "strict-transport-security": "",
            "x-content-type-options": "",
            "x-frame-options": "",
            "content-security-policy": "",
        },
    )
    _user, csrf = _register_and_login(client, email="nflags@example.com")
    project = _create_project(client, csrf, name="P1", domain="example.com")
    _verify_project_dns(client, csrf, project)
    _set_user_flags(email="nflags@example.com", notify_scan=0, notify_findings=0)

    _seed_scan(client, csrf, project)
    _run_worker_once(hooks=_make_hooks(verify_token=project["verification_token"]))

    items = _notifications(client)
    assert items == []


def test_notification_failure_does_not_break_scan(client: TestClient, monkeypatch: Any) -> None:
    _patch_tls(monkeypatch)
    _patch_fetch(monkeypatch)
    _user, csrf = _register_and_login(client, email="nboom@example.com")
    project = _create_project(client, csrf, name="P1", domain="example.com")
    _verify_project_dns(client, csrf, project)
    scan = _seed_scan(client, csrf, project)

    from app.modules.notifications import service as notif_service

    async def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(notif_service, "create_scan_notifications_best_effort", boom)
    _run_worker_once(hooks=_make_hooks(verify_token=project["verification_token"]))

    r = client.get(f"/api/v1/scans/{scan['id']}")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] in {"completed", "failed"}
    # scan completed despite notification failure
    assert body["status"] == "completed"


def test_notification_ownership_404(client: TestClient, monkeypatch: Any) -> None:
    _patch_tls(monkeypatch)
    _patch_fetch(monkeypatch)
    _user1, csrf1 = _register_and_login(client, email="nown1@example.com")
    project = _create_project(client, csrf1, name="P1", domain="example.com")
    _verify_project_dns(client, csrf1, project)
    _seed_scan(client, csrf1, project)
    _run_worker_once(hooks=_make_hooks(verify_token=project["verification_token"]))
    items = _notifications(client)
    assert items
    notif_id = items[0]["id"]

    # second user
    client.cookies.clear()
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    from app.core.config import get_settings
    get_settings.cache_clear()
    _user2, csrf2 = _register_and_login(client, email="nown2@example.com")
    r = client.patch(
        f"/api/v1/notifications/{notif_id}/read",
        json={"read": True},
        headers=_auth_headers(csrf2),
    )
    assert r.status_code == 404


def test_notification_read_and_read_all_idempotent(client: TestClient, monkeypatch: Any) -> None:
    _patch_tls(monkeypatch)
    _patch_fetch(monkeypatch)
    _user, csrf = _register_and_login(client, email="nread@example.com")
    project = _create_project(client, csrf, name="P1", domain="example.com")
    _verify_project_dns(client, csrf, project)
    _seed_scan(client, csrf, project)
    _run_worker_once(hooks=_make_hooks(verify_token=project["verification_token"]))

    items = _notifications(client)
    assert items
    nid = items[0]["id"]
    assert items[0]["read_at"] is None

    r1 = client.patch(f"/api/v1/notifications/{nid}/read", json={"read": True}, headers=_auth_headers(csrf))
    assert r1.status_code == 200
    assert r1.json()["read_at"] is not None
    r2 = client.patch(f"/api/v1/notifications/{nid}/read", json={"read": True}, headers=_auth_headers(csrf))
    assert r2.status_code == 200
    assert r2.json()["read_at"] is not None

    # read-all idempotent
    ra1 = client.post("/api/v1/notifications/read-all", headers=_auth_headers(csrf))
    assert ra1.status_code == 204
    ra2 = client.post("/api/v1/notifications/read-all", headers=_auth_headers(csrf))
    assert ra2.status_code == 204

    unread = client.get("/api/v1/notifications/unread-count")
    assert unread.status_code == 200
    assert unread.json()["unread_count"] == 0


def test_notifications_pagination_and_unread_only(client: TestClient, monkeypatch: Any) -> None:
    _patch_tls(monkeypatch)
    _patch_fetch(monkeypatch)
    _user, csrf = _register_and_login(client, email="npage@example.com")
    project = _create_project(client, csrf, name="P1", domain="example.com")
    _verify_project_dns(client, csrf, project)
    # create two scans -> at least two scan_completed notifications
    _seed_scan(client, csrf, project, path="/a")
    _run_worker_once(hooks=_make_hooks(verify_token=project["verification_token"]))
    _seed_scan(client, csrf, project, path="/b")
    _run_worker_once(hooks=_make_hooks(verify_token=project["verification_token"]))

    r = client.get("/api/v1/notifications?page=1&page_size=1")
    assert r.status_code == 200
    body = r.json()
    assert body["page"] == 1
    assert body["page_size"] == 1
    assert body["total"] >= 2
    assert len(body["items"]) == 1
    assert "unread_count" in body

    # mark one read then filter unread_only
    nid = body["items"][0]["id"]
    client.patch(f"/api/v1/notifications/{nid}/read", json={"read": True}, headers=_auth_headers(csrf))
    r2 = client.get("/api/v1/notifications?unread_only=true")
    assert r2.status_code == 200
    body2 = r2.json()
    assert all(n["read_at"] is None for n in body2["items"])
    assert body2["total"] >= 1


def test_notification_bad_id_returns_404_not_500(client: TestClient) -> None:
    _register_and_login(client, email="nbad@example.com")
    r = client.patch(
        "/api/v1/notifications/not-a-real-id/read",
        json={"read": True},
        headers={"X-CSRF-Token": client.get("/api/v1/auth/session").json()["csrf_token"], "Origin": "http://testserver"},
    )
    assert r.status_code in {404, 422}
    assert r.status_code != 500
