from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import get_settings
from app.core.security import hash_token
from app.db.models import AuditLog, PasswordReset, User
from app.db.models import Session as SessionModel
from app.db.session import get_session_local


def _register(
    client: TestClient, email: str = "a@example.com", password: str = "long-enough-password-1"
) -> dict[str, Any]:
    r = client.post(
        "/api/v1/auth/register",
        json={"name": "Alice", "email": email, "password": password, "accept_terms": True},
    )
    assert r.status_code == 201, r.text
    data: dict[str, Any] = r.json()
    return data


def _login(client: TestClient, email: str, password: str) -> TestClient:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return client


def _csrf(client: TestClient) -> str:
    r = client.get("/api/v1/auth/session")
    assert r.status_code == 200
    token = r.json()["csrf_token"]
    assert isinstance(token, str)
    return token


def _auth_headers(client: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": _csrf(client), "Origin": "http://testserver"}


async def _db_rows[T](model: type[T]) -> list[T]:
    session_local = get_session_local()
    async with session_local() as db:
        res = await db.execute(select(model))
        return list(res.scalars().all())


def db_rows[T](model: type[T]) -> list[T]:
    return asyncio.run(_db_rows(model))


def test_register_first_account_then_closed(client: TestClient) -> None:
    r = client.post(
        "/api/v1/auth/register",
        json={
            "name": "A",
            "email": "a@example.com",
            "password": "long-enough-password-1",
            "accept_terms": True,
        },
    )
    assert r.status_code == 201
    # second user - registration closed by default
    client.cookies.clear()
    r2 = client.post(
        "/api/v1/auth/register",
        json={
            "name": "B",
            "email": "b@example.com",
            "password": "long-enough-password-2",
            "accept_terms": True,
        },
    )
    assert r2.status_code == 403
    assert r2.json()["error"]["code"] == "REGISTRATION_CLOSED"


def test_register_two_different_emails_same_time_first_account(app_client: TestClient) -> None:
    # Use separate clients sharing same app/db via same TestClient app; app_client fixture gives one.
    # We need two concurrent register attempts. Use threads against the same app.
    app = app_client.app
    results: list[int] = []

    def do(email: str) -> int:
        with TestClient(app, headers={"Origin": "http://testserver"}) as c:
            r = c.post(
                "/api/v1/auth/register",
                json={
                    "name": "U",
                    "email": email,
                    "password": "long-enough-password-1",
                    "accept_terms": True,
                },
            )
            return r.status_code

    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = [ex.submit(do, "race1@example.com"), ex.submit(do, "race2@example.com")]
        results = [f.result() for f in futs]

    assert (
        sorted(results) == [201, 403]
        or sorted(results) == [201, 409]
        or sorted(results) == [201, 403]
    )
    users = db_rows(User)
    assert len(users) == 1


def test_login_wrong_password_and_unknown_email_same_shape(client: TestClient) -> None:
    _register(client, "known@example.com", "long-enough-password-1")
    client.cookies.clear()
    r1 = client.post(
        "/api/v1/auth/login",
        json={"email": "known@example.com", "password": "wrong-password-12345"},
    )
    r2 = client.post(
        "/api/v1/auth/login",
        json={"email": "unknown@example.com", "password": "wrong-password-12345"},
    )
    assert r1.status_code == 401
    assert r2.status_code == 401
    assert r1.json()["error"]["code"] == "BAD_CREDENTIALS"
    assert r2.json()["error"]["code"] == "BAD_CREDENTIALS"
    assert r1.json()["error"]["message"] == r2.json()["error"]["message"]


def test_login_rate_limit_and_parallel_attempts(app_client: TestClient) -> None:
    # Register a user first
    _register(app_client, "rate@example.com", "long-enough-password-1")
    app = app_client.app

    def attempt(i: int) -> int:
        with TestClient(app, headers={"Origin": "http://testserver"}) as c:
            r = c.post(
                "/api/v1/auth/login",
                json={"email": "rate@example.com", "password": f"wrong-password-{i}-1234"},
            )
            return r.status_code

    # 5 allowed failures, 6th+ should be 429; run some in parallel to exercise atomicity
    statuses: list[int] = []
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(attempt, i) for i in range(8)]
        statuses = [f.result() for f in futs]
    assert 429 in statuses
    assert statuses.count(401) <= 5


def test_csrf_origin_missing_and_wrong(client: TestClient) -> None:
    # missing origin on state-changing signed-out request
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "a@example.com", "password": "long-enough-password-1"},
        headers={"Origin": ""},
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "CSRF_FAILED"

    r = client.post(
        "/api/v1/auth/login",
        json={"email": "a@example.com", "password": "long-enough-password-1"},
        headers={"Origin": "http://evil.example"},
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "CSRF_FAILED"


def test_signed_out_state_changing_requires_json_content_type(client: TestClient) -> None:
    # send form data (not json) - should be rejected
    r = client.post(
        "/api/v1/auth/login",
        content="email=a@example.com&password=long-enough-password-1",
        headers={
            "Origin": "http://testserver",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "BAD_REQUEST"


def test_signed_in_csrf_required(client: TestClient) -> None:
    _register(client)
    # missing CSRF token
    r = client.post("/api/v1/auth/logout", headers={"Origin": "http://testserver"})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "CSRF_FAILED"
    # wrong CSRF
    r = client.post(
        "/api/v1/auth/logout", headers={"Origin": "http://testserver", "X-CSRF-Token": "wrong"}
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "CSRF_FAILED"


def test_session_expiry_and_revocation(client: TestClient) -> None:
    _register(client)
    csrf = _csrf(client)
    # Expire session by editing DB
    sessions = db_rows(SessionModel)
    assert len(sessions) == 1
    s = sessions[0]

    async def _expire() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            row = await db.get(SessionModel, s.id)
            assert row is not None
            row.expires_at = (
                (datetime.now(UTC) - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
            )
            await db.commit()

    asyncio.run(_expire())
    r = client.get("/api/v1/auth/session")
    assert r.status_code == 200
    assert r.json()["user"] is None
    assert r.json()["csrf_token"] == ""

    # revocation: login, get session, logout, ensure session gone
    _login(client, "a@example.com", "long-enough-password-1")
    csrf = _csrf(client)
    r = client.post(
        "/api/v1/auth/logout", headers={"Origin": "http://testserver", "X-CSRF-Token": csrf}
    )
    assert r.status_code == 204
    r = client.get("/api/v1/auth/session")
    assert r.json()["user"] is None


def test_reset_token_single_use_and_expiry(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EMAIL_ENABLED", "true")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_FROM", "noreply@example.test")
    monkeypatch.setenv("SMTP_USER", "user")
    monkeypatch.setenv("SMTP_PASSWORD", "pass")
    get_settings.cache_clear()
    _register(client, "reset@example.com", "long-enough-password-1")
    client.cookies.clear()

    # request reset
    with patch("smtplib.SMTP"):
        r = client.post("/api/v1/auth/forgot-password", json={"email": "reset@example.com"})
    assert r.status_code == 202

    resets = db_rows(PasswordReset)
    assert len(resets) == 1
    # We don't know raw token from DB (hashed). Create a token through CLI helper for deterministic test.
    # Instead, use the known hash by generating through service? Easier: insert a known token.
    from app.core.security import generate_token

    raw = generate_token(32)

    async def _set_token() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            row = (await db.execute(select(PasswordReset))).scalars().first()
            assert row is not None
            row.token_hash = hash_token(raw)
            row.expires_at = (
                (datetime.now(UTC) + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
            )
            row.used_at = None
            await db.commit()

    asyncio.run(_set_token())

    r = client.post(
        "/api/v1/auth/reset-password", json={"token": raw, "password": "new-long-enough-password-1"}
    )
    assert r.status_code == 204
    # reuse
    r = client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw, "password": "another-long-enough-password"},
    )
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "TOKEN_INVALID"

    # expired
    raw2 = generate_token(32)

    async def _add_expired() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            user = (await db.execute(select(User))).scalars().first()
            assert user is not None
            db.add(
                PasswordReset(
                    user_id=user.id,
                    token_hash=hash_token(raw2),
                    expires_at=(datetime.now(UTC) - timedelta(minutes=1))
                    .isoformat()
                    .replace("+00:00", "Z"),
                    used_at=None,
                )
            )
            await db.commit()

    asyncio.run(_add_expired())
    r = client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw2, "password": "new-long-enough-password-2"},
    )
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "TOKEN_INVALID"


def test_forgot_password_contract(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    # email disabled -> 503 for any address
    monkeypatch.setenv("EMAIL_ENABLED", "false")
    get_settings.cache_clear()
    r = client.post("/api/v1/auth/forgot-password", json={"email": "any@example.com"})
    assert r.status_code == 503
    assert r.json()["error"]["code"] == "EMAIL_NOT_CONFIGURED"

    # email enabled -> 202 for any address
    monkeypatch.setenv("EMAIL_ENABLED", "true")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_FROM", "noreply@example.test")
    monkeypatch.setenv("SMTP_USER", "user")
    monkeypatch.setenv("SMTP_PASSWORD", "pass")
    get_settings.cache_clear()
    with patch("smtplib.SMTP"):
        r = client.post("/api/v1/auth/forgot-password", json={"email": "any@example.com"})
        assert r.status_code == 202
        r = client.post("/api/v1/auth/forgot-password", json={"email": "nobody@example.com"})
        assert r.status_code == 202


def test_common_password_rejected(client: TestClient) -> None:
    # common password from list (12+ chars)
    r = client.post(
        "/api/v1/auth/register",
        json={
            "name": "A",
            "email": "a@example.com",
            "password": "qwertyuiop123",
            "accept_terms": True,
        },
    )
    assert r.status_code == 422


def test_body_size_limit_counts_actual_bytes(client: TestClient) -> None:
    big = "a" * (64 * 1024 + 10)
    r = client.post(
        "/api/v1/auth/login",
        content=big,
        headers={"Origin": "http://testserver", "Content-Type": "application/json"},
    )
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "REQUEST_TOO_LARGE"


def test_security_headers_on_success_and_error(client: TestClient) -> None:
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    for h in [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "X-Request-ID",
    ]:
        assert r.headers.get(h)

    r = client.get("/api/v1/does-not-exist")
    assert r.status_code == 404
    for h in [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "X-Request-ID",
    ]:
        assert r.headers.get(h)


def test_user_a_cannot_delete_b_session(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Allow registration for creating second user
    _register(app_client, "a@example.com", "long-enough-password-1")
    csrf_a = _csrf(app_client)
    # create user B by enabling registration
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    get_settings.cache_clear()
    client_b = TestClient(app_client.app, headers={"Origin": "http://testserver"})
    r = client_b.post(
        "/api/v1/auth/register",
        json={
            "name": "B",
            "email": "b@example.com",
            "password": "long-enough-password-2",
            "accept_terms": True,
        },
    )
    assert r.status_code == 201
    # get B session id
    b_sessions = client_b.get("/api/v1/me/sessions")
    assert b_sessions.status_code == 200
    b_session_id = b_sessions.json()["items"][0]["id"]

    # A tries to delete B's session
    r = app_client.delete(
        f"/api/v1/me/sessions/{b_session_id}",
        headers={"Origin": "http://testserver", "X-CSRF-Token": csrf_a},
    )
    assert r.status_code == 404


def test_audit_login_success_failure_and_password_change(client: TestClient) -> None:
    _register(client, "audit@example.com", "long-enough-password-1")
    client.cookies.clear()
    # failure
    client.post(
        "/api/v1/auth/login",
        json={"email": "audit@example.com", "password": "wrong-password-12345"},
    )
    # success
    client.post(
        "/api/v1/auth/login",
        json={"email": "audit@example.com", "password": "long-enough-password-1"},
    )
    csrf = _csrf(client)
    client.post(
        "/api/v1/me/password",
        json={
            "current_password": "long-enough-password-1",
            "new_password": "new-long-enough-password-1",
        },
        headers={"Origin": "http://testserver", "X-CSRF-Token": csrf},
    )
    actions = [a.action for a in db_rows(AuditLog)]
    assert "login_failure" in actions
    assert "login_success" in actions
    assert "password_change_success" in actions
