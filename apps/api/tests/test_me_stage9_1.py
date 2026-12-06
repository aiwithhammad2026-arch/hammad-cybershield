from __future__ import annotations

from typing import Any, cast

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.db.models import AuditLog
from app.db.session import get_session_local


def _register_and_login(client: TestClient, *, email: str = "user@example.com") -> tuple[dict[str, Any], str]:
    r = client.post(
        "/api/v1/auth/register",
        json={"name": "User", "email": email, "password": "long-enough-password-123", "accept_terms": True},
    )
    assert r.status_code == 201, r.text
    s = client.get("/api/v1/auth/session")
    assert s.status_code == 200
    body = s.json()
    return cast(dict[str, Any], body["user"]), cast(str, body["csrf_token"])


def _auth_headers(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf, "Origin": "http://testserver"}


def _count_audit(action: str) -> int:
    async def _run() -> int:
        session_local = get_session_local()
        async with session_local() as db:
            res = await db.execute(select(func.count()).select_from(AuditLog).where(AuditLog.action == action))
            return int(res.scalar_one())

    import asyncio

    return asyncio.run(_run())


def test_patch_me_success_partial_and_returns_same_shape(client: TestClient) -> None:
    _user, csrf = _register_and_login(client)
    r = client.patch(
        "/api/v1/me",
        json={"name": "  New Name  ", "theme": "light"},
        headers=_auth_headers(csrf),
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["name"] == "New Name"
    assert body["theme"] == "light"
    assert body["email"] == "user@example.com"
    assert body["notify_scan"] is True
    assert body["notify_findings"] is True
    assert set(body.keys()) == {"id", "email", "name", "theme", "notify_scan", "notify_findings"}


def test_patch_me_validation_unknown_field_and_bad_values(client: TestClient) -> None:
    _user, csrf = _register_and_login(client)

    bad_cases = [
        {"email": "x@example.com"},
        {"hacker": True},
        {"theme": "blue"},
        {"name": "   "},
        {"name": ""},
        {"notify_scan": "true"},
        {"notify_findings": 1},
    ]
    for payload in bad_cases:
        r = client.patch("/api/v1/me", json=payload, headers=_auth_headers(csrf))
        assert r.status_code == 422, (payload, r.status_code, r.text)


def test_patch_me_requires_auth_csrf_origin(client: TestClient) -> None:
    _user, csrf = _register_and_login(client)

    # signed-out
    anon = TestClient(client.app, headers={"Origin": "http://testserver"}, raise_server_exceptions=False)
    r = anon.patch("/api/v1/me", json={"name": "X"})
    assert r.status_code == 401, r.text
    assert r.json()["error"]["code"] == "NOT_SIGNED_IN"

    # missing CSRF
    r = client.patch("/api/v1/me", json={"name": "X"}, headers={"Origin": "http://testserver"})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "CSRF_FAILED"

    # missing Origin (use client without default Origin header, keep session cookie)
    no_origin = TestClient(client.app, raise_server_exceptions=False)
    no_origin.cookies.update(client.cookies)
    r = no_origin.patch("/api/v1/me", json={"name": "X"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "CSRF_FAILED"


def test_patch_me_noop_creates_no_audit_row(client: TestClient) -> None:
    _user, csrf = _register_and_login(client)
    before = _count_audit("me.update")

    # no-op (same values)
    r = client.patch(
        "/api/v1/me",
        json={"name": "User", "theme": "dark", "notify_scan": True, "notify_findings": True},
        headers=_auth_headers(csrf),
    )
    assert r.status_code == 200
    assert _count_audit("me.update") == before

    # real change
    r = client.patch("/api/v1/me", json={"notify_scan": False}, headers=_auth_headers(csrf))
    assert r.status_code == 200
    assert r.json()["notify_scan"] is False
    assert _count_audit("me.update") == before + 1


def test_patch_me_signed_out_401_not_500(client: TestClient) -> None:
    anon = TestClient(client.app, headers={"Origin": "http://testserver"}, raise_server_exceptions=False)
    r = anon.patch("/api/v1/me", json={"name": "X"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "NOT_SIGNED_IN"


def test_me_endpoints_signed_out_return_401(client: TestClient) -> None:
    anon = TestClient(client.app, headers={"Origin": "http://testserver"}, raise_server_exceptions=False)
    cases = [
        ("GET", "/api/v1/me"),
        ("PATCH", "/api/v1/me"),
        ("DELETE", "/api/v1/me"),
        ("POST", "/api/v1/me/password"),
        ("GET", "/api/v1/me/sessions"),
        ("DELETE", "/api/v1/me/sessions/some-id"),
    ]
    for method, path in cases:
        if method == "GET":
            resp = anon.get(path)
        elif method == "PATCH":
            resp = anon.patch(path, json={"name": "X"})
        elif method == "DELETE":
            if path == "/api/v1/me":
                resp = anon.request("DELETE", path, json={"password": "long-enough-password-123"})
            else:
                resp = anon.delete(path)
        elif method == "POST":
            resp = anon.post(path, json={"current_password": "long-enough-password-123", "new_password": "new-long-enough-password-123"})
        else:
            raise AssertionError(method)
        assert resp.status_code == 401, (method, path, resp.status_code, resp.text)
        body = resp.json()
        assert body["error"]["code"] == "NOT_SIGNED_IN", (method, path, body)


def test_change_password_wrong_current_rate_limited_and_success_flow(client: TestClient) -> None:
    _user, csrf = _register_and_login(client, email="pw@example.com")

    # wrong current password -> 401
    r = client.post(
        "/api/v1/me/password",
        json={"current_password": "wrong-password-12345", "new_password": "brand-new-password-123"},
        headers=_auth_headers(csrf),
    )
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "BAD_CREDENTIALS"

    # 4 more wrong attempts => total 5 failures counted; 6th request should be rate limited
    for _ in range(4):
        r = client.post(
            "/api/v1/me/password",
            json={"current_password": "wrong-password-12345", "new_password": "brand-new-password-123"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code in {401, 429}
    r = client.post(
        "/api/v1/me/password",
        json={"current_password": "wrong-password-12345", "new_password": "brand-new-password-123"},
        headers=_auth_headers(csrf),
    )
    assert r.status_code == 429
    assert r.json()["error"]["code"] == "RATE_LIMITED"


def test_change_password_success_keeps_current_session_and_revokes_others(client: TestClient) -> None:
    _user, csrf = _register_and_login(client, email="pw2@example.com")

    # Create a second session by logging in again in a separate client.
    other = TestClient(client.app, headers={"Origin": "http://testserver"})
    r = other.post("/api/v1/auth/login", json={"email": "pw2@example.com", "password": "long-enough-password-123"})
    assert r.status_code == 200

    sessions = client.get("/api/v1/me/sessions")
    assert sessions.status_code == 200
    items = sessions.json()["items"]
    assert len(items) == 2

    r = client.post(
        "/api/v1/me/password",
        json={"current_password": "long-enough-password-123", "new_password": "new-long-enough-password-123"},
        headers=_auth_headers(csrf),
    )
    assert r.status_code == 204

    # current session still works
    me = client.get("/api/v1/me")
    assert me.status_code == 200

    # other session is gone
    other_me = other.get("/api/v1/me")
    assert other_me.status_code == 401

    # CSRF rotated: old CSRF should fail, new should work
    bad = client.patch("/api/v1/me", json={"theme": "light"}, headers=_auth_headers(csrf))
    assert bad.status_code == 403
    assert bad.json()["error"]["code"] == "CSRF_FAILED"

    session = client.get("/api/v1/auth/session")
    new_csrf = session.json()["csrf_token"]
    assert new_csrf
    assert new_csrf != csrf
    ok = client.patch("/api/v1/me", json={"theme": "light"}, headers=_auth_headers(new_csrf))
    assert ok.status_code == 200
    assert ok.json()["theme"] == "light"


def test_sessions_list_has_no_token_fields_and_revoke_own_other(client: TestClient, monkeypatch: Any) -> None:
    _user, csrf = _register_and_login(client, email="sess@example.com")
    other = TestClient(client.app, headers={"Origin": "http://testserver"})
    r = other.post("/api/v1/auth/login", json={"email": "sess@example.com", "password": "long-enough-password-123"})
    assert r.status_code == 200

    listed = client.get("/api/v1/me/sessions")
    assert listed.status_code == 200
    items = listed.json()["items"]
    assert len(items) == 2
    # No token/hash/csrf fields
    for item in items:
        assert "token" not in item
        assert "token_hash" not in item
        assert "csrf_token" not in item
        assert set(item.keys()) == {"id", "user_agent", "created_at", "last_seen_at", "expires_at", "current"}

    not_current = next(i for i in items if i["current"] is False)

    # revoke other user's session => 404 (create second user in separate client)
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    from app.core.config import get_settings
    get_settings.cache_clear()
    user2_client = TestClient(client.app, headers={"Origin": "http://testserver"})
    _user2, csrf2_real = _register_and_login(user2_client, email="other@example.com")

    # user2 tries to revoke user1's session
    r = user2_client.delete(f"/api/v1/me/sessions/{not_current['id']}", headers=_auth_headers(csrf2_real))
    assert r.status_code == 404

    # revoke own non-current session works
    # login back as sess@example.com
    sess_client = TestClient(client.app, headers={"Origin": "http://testserver"})
    login1 = sess_client.post("/api/v1/auth/login", json={"email": "sess@example.com", "password": "long-enough-password-123"})
    assert login1.status_code == 200
    s1 = sess_client.get("/api/v1/auth/session")
    csrf1 = s1.json()["csrf_token"]
    listed2 = sess_client.get("/api/v1/me/sessions")
    items2 = listed2.json()["items"]
    other_session = next(i for i in items2 if i["current"] is False)
    r = sess_client.delete(f"/api/v1/me/sessions/{other_session['id']}", headers=_auth_headers(csrf1))
    assert r.status_code == 204

    # revoking current session: 204 and cookie cleared / session no longer valid
    listed3 = sess_client.get("/api/v1/me/sessions")
    current_now = next(i for i in listed3.json()["items"] if i["current"] is True)
    r = sess_client.delete(f"/api/v1/me/sessions/{current_now['id']}", headers=_auth_headers(csrf1))
    assert r.status_code == 204
    me_after = sess_client.get("/api/v1/me")
    assert me_after.status_code == 401
