from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.main import create_app
from app.schemas.scans import ScanCreateRequest, validate_scan_path

DOCUMENTED_ENDPOINTS: set[tuple[str, str]] = {
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/auth/session"),
    ("POST", "/api/v1/auth/register"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/logout"),
    ("POST", "/api/v1/auth/forgot-password"),
    ("POST", "/api/v1/auth/reset-password"),
    ("GET", "/api/v1/me"),
    ("PATCH", "/api/v1/me"),
    ("DELETE", "/api/v1/me"),
    ("POST", "/api/v1/me/password"),
    ("GET", "/api/v1/me/sessions"),
    ("DELETE", "/api/v1/me/sessions/{session_id}"),
    ("GET", "/api/v1/dashboard/summary"),
    ("GET", "/api/v1/projects"),
    ("POST", "/api/v1/projects"),
    ("GET", "/api/v1/projects/{project_id}"),
    ("PATCH", "/api/v1/projects/{project_id}"),
    ("DELETE", "/api/v1/projects/{project_id}"),
    ("POST", "/api/v1/projects/{project_id}/verify"),
    ("GET", "/api/v1/scans"),
    ("POST", "/api/v1/scans"),
    ("GET", "/api/v1/scans/{scan_id}"),
    ("POST", "/api/v1/scans/{scan_id}/cancel"),
    ("GET", "/api/v1/findings"),
    ("GET", "/api/v1/findings/{finding_id}"),
    ("PATCH", "/api/v1/findings/{finding_id}"),
    ("GET", "/api/v1/reports"),
    ("POST", "/api/v1/reports"),
    ("GET", "/api/v1/reports/{report_id}"),
    ("GET", "/api/v1/reports/{report_id}/download"),
    ("DELETE", "/api/v1/reports/{report_id}"),
    ("GET", "/api/v1/notifications"),
    ("GET", "/api/v1/notifications/unread-count"),
    ("PATCH", "/api/v1/notifications/{notification_id}/read"),
    ("POST", "/api/v1/notifications/read-all"),
    ("DELETE", "/api/v1/notifications"),
    ("GET", "/api/v1/assistant/status"),
    ("GET", "/api/v1/assistant/messages"),
    ("POST", "/api/v1/assistant/messages"),
}

IMPLEMENTED_ENDPOINTS: set[tuple[str, str]] = {
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/auth/session"),
    ("POST", "/api/v1/auth/register"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/logout"),
    ("POST", "/api/v1/auth/forgot-password"),
    ("POST", "/api/v1/auth/reset-password"),
    ("GET", "/api/v1/me"),
    ("PATCH", "/api/v1/me"),
    ("DELETE", "/api/v1/me"),
    ("POST", "/api/v1/me/password"),
    ("GET", "/api/v1/me/sessions"),
    ("DELETE", "/api/v1/me/sessions/{session_id}"),
    ("GET", "/api/v1/dashboard/summary"),
    ("GET", "/api/v1/projects"),
    ("POST", "/api/v1/projects"),
    ("GET", "/api/v1/projects/{project_id}"),
    ("PATCH", "/api/v1/projects/{project_id}"),
    ("DELETE", "/api/v1/projects/{project_id}"),
    ("POST", "/api/v1/projects/{project_id}/verify"),
    ("GET", "/api/v1/scans"),
    ("POST", "/api/v1/scans"),
    ("GET", "/api/v1/scans/{scan_id}"),
    ("POST", "/api/v1/scans/{scan_id}/cancel"),
    ("GET", "/api/v1/findings"),
    ("GET", "/api/v1/findings/{finding_id}"),
    ("PATCH", "/api/v1/findings/{finding_id}"),
    ("GET", "/api/v1/reports"),
    ("POST", "/api/v1/reports"),
    ("GET", "/api/v1/reports/{report_id}"),
    ("GET", "/api/v1/reports/{report_id}/download"),
    ("DELETE", "/api/v1/reports/{report_id}"),
    ("GET", "/api/v1/notifications"),
    ("GET", "/api/v1/notifications/unread-count"),
    ("PATCH", "/api/v1/notifications/{notification_id}/read"),
    ("POST", "/api/v1/notifications/read-all"),
}


def _client() -> TestClient:
    return TestClient(create_app(), headers={"Origin": "http://testserver"})


def _openapi_paths() -> set[tuple[str, str]]:
    app = create_app()
    schema = app.openapi()
    endpoints: set[tuple[str, str]] = set()
    for path, methods in schema.get("paths", {}).items():
        for method in methods:
            if method.lower() in {"get", "post", "patch", "delete", "put"}:
                endpoints.add((method.upper(), path))
    return endpoints


def test_documented_endpoints_exist_and_no_extra_api_routes() -> None:
    actual = {ep for ep in _openapi_paths() if ep[1].startswith("/api/v1")}
    assert actual == DOCUMENTED_ENDPOINTS


def test_stub_endpoints_return_not_implemented_with_error_format() -> None:
    client = _client()
    samples: list[tuple[str, str, dict[str, Any] | None]] = [
        ("DELETE", "/api/v1/notifications", None),
    ]
    for method, path, body in samples:
        response = client.request(method, path, json=body)
        assert response.status_code == 501
        assert response.headers.get("X-Request-ID")
        payload = response.json()
        assert payload["error"]["code"] == "NOT_IMPLEMENTED"
        assert payload["error"]["message"]
        assert payload["error"]["request_id"] == response.headers["X-Request-ID"]
        assert isinstance(payload["error"]["fields"], dict)


def test_validation_error_format_and_no_submitted_values() -> None:
    client = _client()
    secret_password = "SUPER_SECRET_PASSWORD_123!"
    secret_token = "SECRET_RESET_TOKEN_ABC"
    response = client.post(
        "/api/v1/auth/register",
        json={
            "name": "",
            "email": "not-an-email",
            "password": secret_password,
            "accept_terms": False,
            "extra": "nope",
        },
    )
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert body["error"]["request_id"]
    assert response.headers.get("X-Request-ID") == body["error"]["request_id"]
    assert isinstance(body["error"]["fields"], dict)
    text = json.dumps(body)
    assert secret_password not in text
    assert "SUPER_SECRET_PASSWORD" not in text

    response2 = client.post(
        "/api/v1/auth/reset-password",
        json={"token": secret_token, "password": "short"},
    )
    assert response2.status_code == 422
    assert secret_token not in json.dumps(response2.json())


def test_404_405_500_use_error_format() -> None:
    client = _client()

    response_404 = client.get("/api/v1/does-not-exist")
    assert response_404.status_code == 404
    assert response_404.json()["error"]["code"] == "NOT_FOUND"
    assert response_404.headers.get("X-Request-ID")

    response_405 = client.post("/api/v1/health")
    assert response_405.status_code == 405
    assert response_405.json()["error"]["code"] == "METHOD_NOT_ALLOWED"
    assert response_405.headers.get("X-Request-ID")

    boom_app = create_app()

    @boom_app.get("/api/v1/boom")
    async def boom() -> dict[str, str]:
        raise RuntimeError("secret-db-password")

    boom_client = TestClient(
        boom_app, raise_server_exceptions=False, headers={"Origin": "http://testserver"}
    )
    response_500 = boom_client.get("/api/v1/boom")
    assert response_500.status_code == 500
    payload = response_500.json()
    assert payload["error"]["code"] == "INTERNAL_ERROR"
    assert payload["error"]["message"] == "Internal server error."
    assert "secret-db-password" not in json.dumps(payload)
    assert response_500.headers.get("X-Request-ID")



def test_delete_me_openapi_documents_password_body_and_signed_out_still_401() -> None:
    # Exported OpenAPI must document the body even though runtime parses it after auth.
    schema_path = Path(__file__).resolve().parents[1] / "openapi.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    op = schema["paths"]["/api/v1/me"]["delete"]
    rb = op["requestBody"]
    assert rb["required"] is True
    body_schema = rb["content"]["application/json"]["schema"]
    # schema may be inline or a ref; support inline (our chosen form)
    if "$ref" in body_schema:
        ref = body_schema["$ref"].split("/")[-1]
        body_schema = schema["components"]["schemas"][ref]
    assert "password" in body_schema["properties"]
    assert "password" in body_schema.get("required", [])

    # Signed-out still returns 401 with missing or invalid body.
    client = _client()
    resp_missing = client.request("DELETE", "/api/v1/me")
    assert resp_missing.status_code == 401
    assert resp_missing.json()["error"]["code"] == "NOT_SIGNED_IN"

    resp_invalid = client.request(
        "DELETE",
        "/api/v1/me",
        content=b"not-json",
        headers={"Content-Type": "application/json"},
    )
    assert resp_invalid.status_code == 401
    assert resp_invalid.json()["error"]["code"] == "NOT_SIGNED_IN"

def test_openapi_has_no_password_or_token_hash_fields() -> None:
    schema = create_app().openapi()
    text = json.dumps(schema)
    assert "password_hash" not in text
    assert "token_hash" not in text


def test_documented_limits_and_validation_rules() -> None:
    client = _client()

    # password length 12-128
    r = client.post(
        "/api/v1/auth/register",
        json={"name": "A", "email": "a@example.com", "password": "short", "accept_terms": True},
    )
    assert r.status_code == 422
    r = client.post(
        "/api/v1/auth/register",
        json={"name": "A", "email": "a@example.com", "password": "x" * 129, "accept_terms": True},
    )
    assert r.status_code == 422

    # accept_terms must be true
    r = client.post(
        "/api/v1/auth/register",
        json={
            "name": "A",
            "email": "a@example.com",
            "password": "long-enough-password",
            "accept_terms": False,
        },
    )
    assert r.status_code == 422

    # page_size max 100
    r = client.get("/api/v1/projects?page_size=101")
    assert r.status_code == 422

    # allow-listed sort
    r = client.get("/api/v1/projects?sort=drop_table")
    assert r.status_code == 422

    # assistant content max 1000
    r = client.post("/api/v1/assistant/messages", json={"finding_id": "f1", "content": "x" * 1001})
    assert r.status_code == 422


def test_scan_path_validation_and_authorized_true() -> None:
    base = {"project_id": "p1", "path": "/", "authorized": True}

    ok = ScanCreateRequest.model_validate(base)
    assert ok.path == "/"

    bad_paths = [
        "no-slash",
        "/ok?query=1",
        "/ok#frag",
        "https://evil.com/path",
        "//evil.com",
        "/a\\b",
        "/has space",
        "/has\tspace",
        "/has\nnewline",
        "/has\rreturn",
        "/has\x00null",
        "/has\x1fcontrol",
        "/has\x7fdel",
        "/has%00null",
        "/has%00",
        "/zero\u200bwidth",
        "/bidi\u202eoverride",
        "/line\u2028sep",
        "/para\u2029sep",
        "/private\ue000use",
    ]
    for path in bad_paths:
        with pytest.raises(ValidationError, match="path"):
            ScanCreateRequest.model_validate({**base, "path": path})

    # authorized must be true
    with pytest.raises(ValidationError, match="authorized"):
        ScanCreateRequest.model_validate({"project_id": "p1", "path": "/", "authorized": False})


def test_scan_path_length_limit() -> None:
    base = {"project_id": "p1", "authorized": True}
    path_512 = "/" + "a" * 511
    path_513 = "/" + "a" * 512

    ok = ScanCreateRequest.model_validate({**base, "path": path_512})
    assert ok.path == path_512

    with pytest.raises(ValidationError, match="path"):
        ScanCreateRequest.model_validate({**base, "path": path_513})

    assert validate_scan_path("/") == "/"


def test_every_stub_returns_501_not_implemented() -> None:
    client = _client()
    valid_bodies: dict[tuple[str, str], dict[str, Any] | None] = {
        ("PATCH", "/api/v1/me"): {"name": "New"},
        ("DELETE", "/api/v1/me"): {"password": "long-enough-password"},
        ("GET", "/api/v1/dashboard/summary"): None,
        ("GET", "/api/v1/projects"): None,
        ("POST", "/api/v1/projects"): {"name": "P", "domain": "example.com"},
        ("GET", "/api/v1/projects/{project_id}"): None,
        ("PATCH", "/api/v1/projects/{project_id}"): {"name": "P2"},
        ("DELETE", "/api/v1/projects/{project_id}"): None,
        ("POST", "/api/v1/projects/{project_id}/verify"): {"method": "dns"},
        ("GET", "/api/v1/findings"): None,
        ("GET", "/api/v1/findings/{finding_id}"): None,
        ("PATCH", "/api/v1/findings/{finding_id}"): {"status": "open"},
        ("GET", "/api/v1/reports"): None,
        ("POST", "/api/v1/reports"): {"scan_id": "s1"},
        ("GET", "/api/v1/reports/{report_id}"): None,
        ("GET", "/api/v1/reports/{report_id}/download"): None,
        ("DELETE", "/api/v1/reports/{report_id}"): None,
        ("DELETE", "/api/v1/notifications"): None,
        ("GET", "/api/v1/assistant/status"): None,
        ("GET", "/api/v1/assistant/messages"): None,
        ("POST", "/api/v1/assistant/messages"): {"finding_id": "f1", "content": "Explain"},
    }
    for method, path in sorted(DOCUMENTED_ENDPOINTS):
        if (method, path) in IMPLEMENTED_ENDPOINTS:
            continue
        sample_path = (
            path.replace("{session_id}", "s1")
            .replace("{project_id}", "p1")
            .replace("{scan_id}", "sc1")
            .replace("{finding_id}", "f1")
            .replace("{report_id}", "r1")
            .replace("{notification_id}", "n1")
        )
        body = valid_bodies.get((method, path))
        response = client.request(method, sample_path, json=body)
        assert response.status_code == 501, (method, path, response.status_code, response.text)
        assert response.json()["error"]["code"] == "NOT_IMPLEMENTED"
        assert response.headers.get("X-Request-ID")


def test_unknown_request_fields_rejected() -> None:
    client = _client()
    cases = [
        (
            "POST",
            "/api/v1/auth/register",
            {
                "name": "A",
                "email": "a@example.com",
                "password": "long-enough-password",
                "accept_terms": True,
                "extra": "x",
            },
        ),
        (
            "POST",
            "/api/v1/auth/login",
            {"email": "a@example.com", "password": "long-enough-password", "extra": "x"},
        ),
        ("PATCH", "/api/v1/me", {"name": "A", "extra": "x"}),
        ("POST", "/api/v1/projects", {"name": "P", "domain": "example.com", "extra": "x"}),
        (
            "POST",
            "/api/v1/scans",
            {"project_id": "p1", "path": "/", "authorized": True, "extra": "x"},
        ),
        ("POST", "/api/v1/assistant/messages", {"finding_id": "f1", "content": "hi", "extra": "x"}),
    ]
    for method, path, body in cases:
        r = client.request(method, path, json=body)
        assert r.status_code == 422, (method, path, r.text)
        assert r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_bad_host_uses_same_error_format() -> None:
    client = TestClient(create_app(), base_url="http://evil.example")
    response = client.get("/api/v1/health", headers={"host": "evil.example"})
    assert response.status_code == 400
    body = response.json()
    assert body["error"]["code"] == "INVALID_HOST"
    assert body["error"]["message"]
    assert body["error"]["request_id"]
    assert isinstance(body["error"]["fields"], dict)
    assert response.headers.get("X-Request-ID") == body["error"]["request_id"]
