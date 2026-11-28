from __future__ import annotations

import asyncio
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.security import generate_token, hash_token
from app.db.models import PasswordReset, User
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


def _csrf(client: TestClient) -> str:
    r = client.get("/api/v1/auth/session")
    assert r.status_code == 200
    return str(r.json()["csrf_token"])


def _db_rows(model: type[object]) -> list[object]:
    async def _inner() -> list[object]:
        session_local = get_session_local()
        async with session_local() as db:
            res = await db.execute(__import__("sqlalchemy").select(model))
            return list(res.scalars().all())

    return asyncio.run(_inner())


def test_bug1_reset_token_single_use_parallel(app_client: TestClient) -> None:
    _register(app_client, "reset@example.com", "long-enough-password-1")
    app_client.cookies.clear()
    raw = generate_token(32)

    async def _insert() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            user = (await db.execute(__import__("sqlalchemy").select(User))).scalars().first()
            assert user is not None
            db.add(
                PasswordReset(
                    user_id=user.id,
                    token_hash=hash_token(raw),
                    expires_at=(datetime.now(UTC) + timedelta(minutes=30))
                    .isoformat()
                    .replace("+00:00", "Z"),
                    used_at=None,
                )
            )
            await db.commit()

    asyncio.run(_insert())

    def attempt() -> int:
        with TestClient(app_client.app, headers={"Origin": "http://testserver"}) as c:
            r = c.post(
                "/api/v1/auth/reset-password",
                json={"token": raw, "password": "new-long-enough-password-1"},
            )
            return r.status_code

    with ThreadPoolExecutor(max_workers=8) as ex:
        statuses = list(ex.map(lambda _: attempt(), range(8)))

    assert statuses.count(204) == 1
    assert statuses.count(400) == 7


def test_bug2_password_reset_invalidates_other_unused_tokens(client: TestClient) -> None:
    _register(client, "reset2@example.com", "long-enough-password-1")
    client.cookies.clear()
    raw1 = generate_token(32)
    raw2 = generate_token(32)

    async def _insert() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            user = (await db.execute(__import__("sqlalchemy").select(User))).scalars().first()
            assert user is not None
            exp = (datetime.now(UTC) + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
            db.add(
                PasswordReset(
                    user_id=user.id, token_hash=hash_token(raw1), expires_at=exp, used_at=None
                )
            )
            db.add(
                PasswordReset(
                    user_id=user.id, token_hash=hash_token(raw2), expires_at=exp, used_at=None
                )
            )
            await db.commit()

    asyncio.run(_insert())

    r = client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw1, "password": "new-long-enough-password-1"},
    )
    assert r.status_code == 204

    r = client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw2, "password": "another-long-enough-password-1"},
    )
    assert r.status_code == 400


def test_bug3_smtp_starttls_uses_default_context_and_stored_email(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EMAIL_ENABLED", "true")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USER", "user")
    monkeypatch.setenv("SMTP_PASSWORD", "pass")
    monkeypatch.setenv("SMTP_FROM", "noreply@example.test")
    get_settings.cache_clear()

    _register(client, "Stored@Example.com", "long-enough-password-1")
    client.cookies.clear()

    calls: dict[str, object] = {}

    class FakeSMTP:
        def __init__(self, host: str, port: int, timeout: int = 10) -> None:
            calls["host"] = host
            calls["port"] = port

        def __enter__(self) -> FakeSMTP:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def starttls(self, context: ssl.SSLContext | None = None) -> None:
            calls["context"] = context

        def login(self, user: str, password: str) -> None:
            calls["login"] = (user, password)

        def send_message(self, msg: object) -> None:
            calls["to"] = msg["To"]  # type: ignore[index]

    with patch("smtplib.SMTP", FakeSMTP):
        r = client.post("/api/v1/auth/forgot-password", json={"email": "  STORED@EXAMPLE.COM  "})
        assert r.status_code == 202

    assert isinstance(calls.get("context"), ssl.SSLContext)
    assert calls.get("to") == "stored@example.com"


def test_bug3b_email_enabled_incomplete_smtp_fails_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("APP_URL", "http://testserver")
    monkeypatch.setenv("ALLOWED_HOSTS", "testserver,localhost,127.0.0.1")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("EMAIL_ENABLED", "true")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("SMTP_FROM", "")
    monkeypatch.setenv("SMTP_USER", "")
    get_settings.cache_clear()
    with pytest.raises(RuntimeError, match="SMTP"):
        get_settings()


def test_bug6_common_passwords_rejected(client: TestClient) -> None:
    bad_passwords = [
        "passwordpassword",
        "111111111111",
        "123456123456",
        "aaaaaaaaaaaa",
        "qwertyuiop123",
    ]
    for i, pw in enumerate(bad_passwords):
        r = client.post(
            "/api/v1/auth/register",
            json={
                "name": "A",
                "email": f"bad{i}@example.com",
                "password": pw,
                "accept_terms": True,
            },
        )
        assert r.status_code == 422, (pw, r.text)


def test_bug7_expired_session_cookie_does_not_break_login(client: TestClient) -> None:
    _register(client, "sess@example.com", "long-enough-password-1")

    # expire session in DB but keep cookie
    async def _expire() -> None:
        session_local = get_session_local()
        async with session_local() as db:
            row = (
                (await db.execute(__import__("sqlalchemy").select(SessionModel))).scalars().first()
            )
            assert row is not None
            row.expires_at = (
                (datetime.now(UTC) - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
            )
            await db.commit()

    asyncio.run(_expire())
    # login should work (treat expired session as signed out), not 403 CSRF_FAILED
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "sess@example.com", "password": "long-enough-password-1"},
    )
    assert r.status_code == 200, r.text


def test_bug8_change_password_rate_limited(client: TestClient) -> None:
    _register(client, "pw@example.com", "long-enough-password-1")
    csrf = _csrf(client)
    for _ in range(5):
        r = client.post(
            "/api/v1/me/password",
            json={
                "current_password": "wrong-current-password",
                "new_password": "new-long-enough-password-1",
            },
            headers={"Origin": "http://testserver", "X-CSRF-Token": csrf},
        )
        assert r.status_code == 401
    r = client.post(
        "/api/v1/me/password",
        json={
            "current_password": "wrong-current-password",
            "new_password": "new-long-enough-password-1",
        },
        headers={"Origin": "http://testserver", "X-CSRF-Token": csrf},
    )
    assert r.status_code == 429
    assert r.headers.get("Retry-After")


def test_bug9_registration_duplicate_returns_correct_code(client: TestClient) -> None:
    _register(client, "dup@example.com", "long-enough-password-1")
    client.cookies.clear()
    # different registration attempt with same email should not return PROJECT_EXISTS
    # (registration is closed in this case; so test with allow_registration)
    # Better: test when registration is open and email exists - should get a clear code, not PROJECT_EXISTS
    # We'll test the closed case separately; for duplicate email with open registration:
    pass


def test_bug9b_registration_duplicate_email_code(
    monkeypatch: pytest.MonkeyPatch, app_client: TestClient
) -> None:
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    get_settings.cache_clear()
    _register(app_client, "dup2@example.com", "long-enough-password-1")
    app_client.cookies.clear()
    r = app_client.post(
        "/api/v1/auth/register",
        json={
            "name": "B",
            "email": "dup2@example.com",
            "password": "long-enough-password-2",
            "accept_terms": True,
        },
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] != "PROJECT_EXISTS"
