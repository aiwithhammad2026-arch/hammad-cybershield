from __future__ import annotations

from typing import Any, cast

from fastapi.testclient import TestClient


def _register(client: TestClient, *, name: str, email: str = "name@example.com") -> Any:
    return client.post(
        "/api/v1/auth/register",
        json={"name": name, "email": email, "password": "long-enough-password-123", "accept_terms": True},
    )


def _register_and_login(client: TestClient, *, email: str = "me@example.com") -> tuple[dict[str, Any], str]:
    r = _register(client, name="User", email=email)
    assert r.status_code == 201, r.text
    s = client.get("/api/v1/auth/session")
    return cast(dict[str, Any], s.json()["user"]), cast(str, s.json()["csrf_token"])


def _headers(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf, "Origin": "http://testserver"}


GOOD_NAMES = [
    "Alice Smith",
    "حماد",  # Arabic/Urdu
    "نوید پښتو",  # Pashto/Urdu mix
    "José María",
    "Aisha 😊",
]

BAD_NAMES = [
    "Bad\nName",
    "Bad\tName",
    "Bad\rName",
    "Bad\x00Name",
    "Bad\u202eName",  # bidi override
    "Bad\u202aName",
    "Bad\u2066Name",
    "Bad\u200fName",
]


def test_register_name_allows_normal_unicode_and_rejects_control_bidi(client: TestClient, monkeypatch: Any) -> None:
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    from app.core.config import get_settings
    get_settings.cache_clear()
    for i, name in enumerate(GOOD_NAMES):
        c = TestClient(client.app, headers={"Origin": "http://testserver"})
        r = _register(c, name=name, email=f"good{i}@example.com")
        assert r.status_code == 201, (name, r.status_code, r.text)
        assert r.json()["user"]["name"] == name.strip()

    for i, name in enumerate(BAD_NAMES):
        c = TestClient(client.app, headers={"Origin": "http://testserver"})
        r = _register(c, name=name, email=f"bad{i}@example.com")
        assert r.status_code == 422, (name, r.status_code, r.text)
        assert r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_patch_me_name_allows_normal_unicode_and_rejects_control_bidi(client: TestClient) -> None:
    _user, csrf = _register_and_login(client, email="patchname@example.com")

    for name in GOOD_NAMES:
        r = client.patch("/api/v1/me", json={"name": name}, headers=_headers(csrf))
        assert r.status_code == 200, (name, r.status_code, r.text)
        assert r.json()["name"] == name.strip()

    for name in BAD_NAMES:
        r = client.patch("/api/v1/me", json={"name": name}, headers=_headers(csrf))
        assert r.status_code == 422, (name, r.status_code, r.text)
        assert r.json()["error"]["code"] == "VALIDATION_ERROR"
