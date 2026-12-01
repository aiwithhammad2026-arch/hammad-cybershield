from __future__ import annotations

import asyncio
import logging
import ssl
import threading
from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import TracebackType
from typing import Any, cast

import httpx2
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect

from app.core.config import get_settings


class FakeResolver:
    def __init__(self, *, ips: list[str] | None = None, txt: list[str] | None = None) -> None:
        self.ips = ips or ["93.184.216.34"]
        self.txt = txt or []
        self.calls: list[tuple[str, str]] = []

    async def resolve_ips(self, hostname: str) -> list[str]:
        self.calls.append(("ips", hostname))
        return list(self.ips)

    async def resolve_txt(self, hostname: str) -> list[str]:
        self.calls.append(("txt", hostname))
        return list(self.txt)


class _Handler(BaseHTTPRequestHandler):
    response_status = 200
    response_headers: list[tuple[str, str]] = [("Content-Type", "text/plain")]
    response_body = b"ok"
    request_paths: list[str] = []

    def do_GET(self) -> None:  # noqa: N802
        type(self).request_paths.append(self.path)
        self.send_response(self.response_status)
        for k, v in self.response_headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(self.response_body)))
        self.end_headers()
        self.wfile.write(self.response_body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _start_http_server(handler: type[_Handler]) -> tuple[ThreadingHTTPServer, int]:
    handler.request_paths = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


class _FixedPortBackend:
    def __init__(self, backend: object, pinned_ip: str, pinned_port: int) -> None:
        self._backend = backend
        self._pinned_ip = pinned_ip
        self._pinned_port = pinned_port

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ):  # type: ignore[no-untyped-def]
        return await self._backend.connect_tcp(  # type: ignore[attr-defined]
            self._pinned_ip,
            self._pinned_port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options=None
    ):  # type: ignore[no-untyped-def]
        raise RuntimeError("not used")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)  # type: ignore[attr-defined]


class _Stream(httpx2.AsyncByteStream):
    def __init__(self, stream: AsyncIterable[bytes] | Iterable[bytes]) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        if isinstance(self._stream, AsyncIterable):
            async for chunk in self._stream:
                yield chunk
            return
        for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        aclose = getattr(self._stream, "aclose", None)
        if callable(aclose):
            await aclose()


class _LocalHTTPTransport(httpx2.AsyncBaseTransport):
    def __init__(self, *, pinned_ip: str, pinned_port: int) -> None:
        import httpcore2

        backend = httpcore2.AnyIOBackend()
        self._pool = httpcore2.AsyncConnectionPool(
            ssl_context=ssl.create_default_context(),
            max_connections=2,
            max_keepalive_connections=0,
            keepalive_expiry=1.0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=_FixedPortBackend(backend, pinned_ip, pinned_port),  # type: ignore[arg-type]
        )

    async def __aenter__(self) -> _LocalHTTPTransport:
        await self._pool.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None = None,
        exc_value: BaseException | None = None,
        traceback: TracebackType | None = None,
    ) -> None:
        await self._pool.__aexit__(exc_type, exc_value, traceback)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        import httpcore2

        req = httpcore2.Request(
            method=request.method,
            url=httpcore2.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        resp = await self._pool.handle_async_request(req)
        return httpx2.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_Stream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


class _LocalTLSHTTPTransport(_LocalHTTPTransport):
    def __init__(
        self,
        *,
        pinned_ip: str,
        pinned_port: int,
        hostname: str,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        import httpcore2

        backend = httpcore2.AnyIOBackend()
        ctx = ssl_context or ssl.create_default_context()
        self._pool = httpcore2.AsyncConnectionPool(
            ssl_context=ctx,
            max_connections=2,
            max_keepalive_connections=0,
            keepalive_expiry=1.0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=_FixedPortBackend(backend, pinned_ip, pinned_port),  # type: ignore[arg-type]
        )


def _transport_to_localhost(local_port: int) -> Callable[..., httpx2.AsyncBaseTransport]:
    def factory(*, pinned_ip: str, host: str, port: int, scheme: str) -> httpx2.AsyncBaseTransport:
        if scheme == "https":
            return _LocalTLSHTTPTransport(
                pinned_ip="127.0.0.1", pinned_port=local_port, hostname=host
            )
        return _LocalHTTPTransport(pinned_ip="127.0.0.1", pinned_port=local_port)

    return factory


def _make_test_cert(tmp_path: Path, dns_names: list[str] | None = None) -> tuple[Path, Path]:
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    dns_names = dns_names or ["example.com"]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _register_and_login(
    client: TestClient,
    *,
    email: str,
    name: str = "User",
    password: str = "long-enough-password-123",
) -> tuple[dict[str, Any], str]:
    # Register first user (may be open or closed depending on env); handle both.
    r = client.post(
        "/api/v1/auth/register",
        json={"name": name, "email": email, "password": password, "accept_terms": True},
    )
    if r.status_code == 201:
        s = client.get("/api/v1/auth/session")
        return cast(dict[str, Any], s.json()["user"]), cast(str, s.json()["csrf_token"])
    # If already registered/closed, try login
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    s = client.get("/api/v1/auth/session")
    assert s.status_code == 200
    return cast(dict[str, Any], s.json()["user"]), cast(str, s.json()["csrf_token"])


def _auth_headers(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf, "Origin": "http://testserver", "Content-Type": "application/json"}


def _create_project(
    client: TestClient, csrf: str, *, name: str = "My Site", domain: str = "example.com"
) -> dict[str, Any]:
    r = client.post(
        "/api/v1/projects", json={"name": name, "domain": domain}, headers=_auth_headers(csrf)
    )
    assert r.status_code == 201, r.text
    return cast(dict[str, Any], r.json())


# --- Migration test ---


def test_projects_migration_upgrade_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "mig.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("APP_URL", "http://testserver")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("ALLOWED_HOSTS", "testserver,localhost,127.0.0.1")
    get_settings.cache_clear()

    cfg = Config("alembic.ini")
    cfg.set_main_option("script_location", "migrations")
    command.upgrade(cfg, "0003_phase5_projects")

    db_url = f"sqlite+pysqlite:///{db_file.as_posix()}"
    engine = create_engine(db_url)
    try:
        insp = inspect(engine)
        assert "projects" in insp.get_table_names()
        cols = {c["name"] for c in insp.get_columns("projects")}
        assert {
            "id",
            "owner_id",
            "name",
            "domain",
            "verification_token",
            "verified_at",
            "created_at",
        } <= cols
    finally:
        engine.dispose()

    get_settings.cache_clear()
    command.downgrade(cfg, "0002_phase4_auth_security")
    engine = create_engine(db_url)
    try:
        insp = inspect(engine)
        assert "projects" not in insp.get_table_names()
    finally:
        engine.dispose()
    get_settings.cache_clear()


# --- CRUD / validation ---


def test_project_create_list_get_update_delete(client: TestClient) -> None:
    user, csrf = _register_and_login(client, email="owner@example.com")
    p = _create_project(client, csrf, name="Site", domain="example.com")
    assert p["name"] == "Site"
    assert p["domain"] == "example.com"
    assert p["verification_token"]
    assert p["verified_at"] is None

    r = client.get("/api/v1/projects")
    assert r.status_code == 200
    data = r.json()
    assert data["total"] == 1
    assert data["items"][0]["id"] == p["id"]

    r = client.get(f"/api/v1/projects/{p['id']}")
    assert r.status_code == 200
    assert r.json()["project"]["id"] == p["id"]
    assert r.json()["trend"] == []

    r = client.patch(
        f"/api/v1/projects/{p['id']}", json={"name": "Renamed"}, headers=_auth_headers(csrf)
    )
    assert r.status_code == 200
    assert r.json()["name"] == "Renamed"

    r = client.delete(f"/api/v1/projects/{p['id']}", headers=_auth_headers(csrf))
    assert r.status_code == 204
    r = client.get(f"/api/v1/projects/{p['id']}")
    assert r.status_code == 404


def test_bad_domain_returns_invalid_target(client: TestClient) -> None:
    _, csrf = _register_and_login(client, email="bad@example.com")
    for bad in [
        "127.0.0.1",
        "localhost",
        "https://example.com",
        "example.com/path",
        "bad domain.com",
        "",
    ]:
        r = client.post(
            "/api/v1/projects", json={"name": "X", "domain": bad}, headers=_auth_headers(csrf)
        )
        assert r.status_code in (400, 422), (bad, r.text)
        if r.status_code == 400:
            assert r.json()["error"]["code"] == "INVALID_TARGET"


def test_duplicate_domain_returns_project_exists(client: TestClient) -> None:
    _, csrf = _register_and_login(client, email="dup@example.com")
    _create_project(client, csrf, name="One", domain="example.com")
    r = client.post(
        "/api/v1/projects",
        json={"name": "Two", "domain": "Example.COM."},
        headers=_auth_headers(csrf),
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "PROJECT_EXISTS"


def test_owner_isolation_404_and_not_in_lists(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, csrf_a = _register_and_login(client, email="a@example.com", name="A")
    p = _create_project(client, csrf_a, name="AProj", domain="a.example.com")

    client.post("/api/v1/auth/logout", headers=_auth_headers(csrf_a))
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    get_settings.cache_clear()
    _, csrf_b = _register_and_login(client, email="b@example.com", name="B")

    r = client.get("/api/v1/projects")
    assert r.status_code == 200
    assert all(item["id"] != p["id"] for item in r.json()["items"])
    for method, path, body in [
        ("GET", f"/api/v1/projects/{p['id']}", None),
        ("PATCH", f"/api/v1/projects/{p['id']}", {"name": "No"}),
        ("DELETE", f"/api/v1/projects/{p['id']}", None),
        ("POST", f"/api/v1/projects/{p['id']}/verify", {"method": "dns"}),
    ]:
        r = client.request(method, path, json=body, headers=_auth_headers(csrf_b))
        assert r.status_code == 404, (method, path, r.text)


def test_search_treats_percent_and_underscore_literally(client: TestClient) -> None:
    _, csrf = _register_and_login(client, email="search@example.com")
    _create_project(client, csrf, name="Alpha", domain="alpha.example.com")
    _create_project(client, csrf, name="Beta", domain="beta.example.com")
    r = client.get("/api/v1/projects?q=%25")
    assert r.status_code == 200
    assert r.json()["total"] == 0
    r = client.get("/api/v1/projects?q=_")
    assert r.status_code == 200
    assert r.json()["total"] == 0
    r = client.get("/api/v1/projects?q=alpha")
    assert r.status_code == 200
    assert r.json()["total"] == 1


def test_random_token_not_in_audit_logs(client: TestClient) -> None:
    _, csrf = _register_and_login(client, email="auditok@example.com")
    p = _create_project(client, csrf, name="A", domain="audit.example.com")
    token = p["verification_token"]
    # trigger some actions
    client.patch(f"/api/v1/projects/{p['id']}", json={"name": "B"}, headers=_auth_headers(csrf))
    client.delete(f"/api/v1/projects/{p['id']}", headers=_auth_headers(csrf))
    # check audit logs in DB
    from sqlalchemy import select

    from app.db.models import AuditLog
    from app.db.session import get_session_local

    async def _check() -> list[str]:
        async with get_session_local()() as db:
            rows = (await db.execute(select(AuditLog))).scalars().all()
            return [f"{r.action}|{r.target}|{r.ip}" for r in rows]

    logs = asyncio.run(_check())
    joined = "\n".join(logs)
    assert token not in joined


def test_verify_dns_success_and_exact_txt(client: TestClient) -> None:
    from app.modules.projects.router import get_verify_injectables

    _, csrf = _register_and_login(client, email="dnsok@example.com")
    p = _create_project(client, csrf, name="D", domain="dns.example.com")
    token = p["verification_token"]
    resolver = FakeResolver(txt=[f"cybershield-verify={token}"])
    cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
        resolver,
        None,
    )
    try:
        r = client.post(
            f"/api/v1/projects/{p['id']}/verify",
            json={"method": "dns"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["verified"] is True
        assert body["method"] == "dns"
        # re-fetch
        g = client.get(f"/api/v1/projects/{p['id']}")
        assert g.json()["project"]["verified_at"] is not None
    finally:
        cast(FastAPI, client.app).dependency_overrides.pop(get_verify_injectables, None)


def test_verify_dns_wrong_txt_returns_verified_false(client: TestClient) -> None:
    from app.modules.projects.router import get_verify_injectables

    _, csrf = _register_and_login(client, email="dnsbad@example.com")
    p = _create_project(client, csrf, name="D", domain="dnsbad.example.com")
    resolver = FakeResolver(txt=["cybershield-verify=wrong"])
    cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
        resolver,
        None,
    )
    try:
        r = client.post(
            f"/api/v1/projects/{p['id']}/verify",
            json={"method": "dns"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 200
        body = r.json()
        assert body["verified"] is False
        assert "93.184" not in (body.get("message") or "")
    finally:
        cast(FastAPI, client.app).dependency_overrides.pop(get_verify_injectables, None)


def test_verify_file_success_status_200_trimmed_body(client: TestClient, tmp_path: Path) -> None:
    from app.modules.projects.router import get_verify_injectables

    _, csrf = _register_and_login(client, email="fileok@example.com")
    p = _create_project(client, csrf, name="F", domain="file.example.com")
    token = p["verification_token"]

    class H(_Handler):
        response_status = 200
        response_body = f"  {token}  \n".encode()

    server, port = _start_http_server(H)
    cert_path, key_path = _make_test_cert(tmp_path, ["file.example.com"])
    tls_server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    tls_server.socket = tls_ctx.wrap_socket(tls_server.socket, server_side=True)
    t = threading.Thread(target=tls_server.serve_forever, daemon=True)
    t.start()
    local_port = tls_server.server_address[1]
    server.shutdown()
    try:
        client_ctx = ssl.create_default_context(cafile=str(cert_path))

        def transport_factory(
            *, pinned_ip: str, host: str, port: int, scheme: str
        ) -> httpx2.AsyncBaseTransport:
            return _LocalTLSHTTPTransport(
                pinned_ip="127.0.0.1", pinned_port=local_port, hostname=host, ssl_context=client_ctx
            )

        resolver = FakeResolver(ips=["93.184.216.34"])
        cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
            resolver,
            transport_factory,
        )
        r = client.post(
            f"/api/v1/projects/{p['id']}/verify",
            json={"method": "file"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 200, r.text
        assert r.json()["verified"] is True
        assert any(pth == "/.well-known/cybershield.txt" for pth in H.request_paths)
    finally:
        cast(FastAPI, client.app).dependency_overrides.pop(get_verify_injectables, None)
        tls_server.shutdown()


def test_verify_file_non_200_or_wrong_body_fails(client: TestClient, tmp_path: Path) -> None:
    from app.modules.projects.router import get_verify_injectables

    _, csrf = _register_and_login(client, email="filebad@example.com")
    p = _create_project(client, csrf, name="F", domain="filebad.example.com")
    cert_path, key_path = _make_test_cert(tmp_path, ["filebad.example.com"])

    class H(_Handler):
        response_status = 404
        response_body = b"nope"

    tls_server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    tls_server.socket = tls_ctx.wrap_socket(tls_server.socket, server_side=True)
    t = threading.Thread(target=tls_server.serve_forever, daemon=True)
    t.start()
    local_port = tls_server.server_address[1]
    try:
        client_ctx = ssl.create_default_context(cafile=str(cert_path))

        def transport_factory(
            *, pinned_ip: str, host: str, port: int, scheme: str
        ) -> httpx2.AsyncBaseTransport:
            return _LocalTLSHTTPTransport(
                pinned_ip="127.0.0.1", pinned_port=local_port, hostname=host, ssl_context=client_ctx
            )

        resolver = FakeResolver(ips=["93.184.216.34"])
        cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
            resolver,
            transport_factory,
        )
        r = client.post(
            f"/api/v1/projects/{p['id']}/verify",
            json={"method": "file"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 200
        assert r.json()["verified"] is False
    finally:
        cast(FastAPI, client.app).dependency_overrides.pop(get_verify_injectables, None)
        tls_server.shutdown()


def test_verify_rate_limit_10_per_hour_counted_before_network(client: TestClient) -> None:
    from app.modules.projects.router import get_verify_injectables

    _, csrf = _register_and_login(client, email="rl@example.com")
    p = _create_project(client, csrf, name="RL", domain="rl.example.com")
    token = p["verification_token"]
    network_calls = {"count": 0}

    class CountingResolver(FakeResolver):
        async def resolve_txt(self, hostname: str) -> list[str]:
            network_calls["count"] += 1
            return [f"cybershield-verify={token}"]

    cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
        CountingResolver(),
        None,
    )
    try:
        for i in range(10):
            r = client.post(
                f"/api/v1/projects/{p['id']}/verify",
                json={"method": "dns"},
                headers=_auth_headers(csrf),
            )
            assert r.status_code == 200, (i, r.text)
        assert network_calls["count"] == 10
        r = client.post(
            f"/api/v1/projects/{p['id']}/verify",
            json={"method": "dns"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 429
        assert r.json()["error"]["code"] == "RATE_LIMITED"
        assert r.headers.get("Retry-After")
        # 11th attempt was rate-limited before network call
        assert network_calls["count"] == 10
    finally:
        cast(FastAPI, client.app).dependency_overrides.pop(get_verify_injectables, None)


def test_no_db_write_lock_during_network_call(client: TestClient) -> None:
    from sqlalchemy import text

    from app.db.session import get_session_local
    from app.modules.projects.router import get_verify_injectables

    _, csrf = _register_and_login(client, email="nolock@example.com")
    p = _create_project(client, csrf, name="NL", domain="nolock.example.com")
    token = p["verification_token"]
    write_completed = {"ok": False}

    class SlowResolver(FakeResolver):
        async def resolve_txt(self, hostname: str) -> list[str]:
            async def _do_write() -> None:
                async with get_session_local()() as db:
                    await db.execute(text("SELECT 1"))
                    await db.commit()
                write_completed["ok"] = True

            # Should be able to acquire DB quickly (no write lock held)
            await asyncio.wait_for(_do_write(), timeout=2)
            await asyncio.sleep(0.1)
            return [f"cybershield-verify={token}"]

    cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
        SlowResolver(),
        None,
    )
    try:
        r = client.post(
            f"/api/v1/projects/{p['id']}/verify",
            json={"method": "dns"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 200
        assert write_completed["ok"] is True
    finally:
        cast(FastAPI, client.app).dependency_overrides.pop(get_verify_injectables, None)


def test_project_deleted_while_verification_runs(client: TestClient) -> None:
    from sqlalchemy import text

    from app.db.session import get_session_local
    from app.modules.projects.router import get_verify_injectables

    _, csrf = _register_and_login(client, email="delrun@example.com")
    p = _create_project(client, csrf, name="D", domain="delrun.example.com")
    token = p["verification_token"]

    class DeletingResolver(FakeResolver):
        async def resolve_txt(self, hostname: str) -> list[str]:
            async with get_session_local()() as db:
                await db.execute(text("DELETE FROM projects WHERE id = :id"), {"id": p["id"]})
                await db.commit()
            return [f"cybershield-verify={token}"]

    cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
        DeletingResolver(),
        None,
    )
    try:
        r = client.post(
            f"/api/v1/projects/{p['id']}/verify",
            json={"method": "dns"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 404
    finally:
        cast(FastAPI, client.app).dependency_overrides.pop(get_verify_injectables, None)


def test_verify_failure_plain_message_no_internal_details(client: TestClient) -> None:
    from app.modules.projects.router import get_verify_injectables
    from app.scanner.client import SafeTargetError

    _, csrf = _register_and_login(client, email="plain@example.com")
    p = _create_project(client, csrf, name="P", domain="plain.example.com")

    class BadResolver(FakeResolver):
        async def resolve_txt(self, hostname: str) -> list[str]:
            raise SafeTargetError("Target resolves to 169.254.169.254")

    cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
        BadResolver(),
        None,
    )
    try:
        r = client.post(
            f"/api/v1/projects/{p['id']}/verify",
            json={"method": "dns"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 200
        body = r.json()
        assert body["verified"] is False
        assert "169.254" not in (body.get("message") or "")
        assert "169.254" not in r.text
    finally:
        cast(FastAPI, client.app).dependency_overrides.pop(get_verify_injectables, None)


def test_audit_logs_for_project_actions(client: TestClient) -> None:
    from sqlalchemy import select

    from app.db.models import AuditLog
    from app.db.session import get_session_local
    from app.modules.projects.router import get_verify_injectables

    _, csrf = _register_and_login(client, email="audit2@example.com")
    p = _create_project(client, csrf, name="A", domain="audit2.example.com")
    token = p["verification_token"]

    # verify failure
    cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
        FakeResolver(txt=["wrong"]),
        None,
    )
    try:
        r = client.post(
            f"/api/v1/projects/{p['id']}/verify",
            json={"method": "dns"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 200 and r.json()["verified"] is False
        # verify success
        cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
            FakeResolver(txt=[f"cybershield-verify={token}"]),
            None,
        )
        r = client.post(
            f"/api/v1/projects/{p['id']}/verify",
            json={"method": "dns"},
            headers=_auth_headers(csrf),
        )
        assert r.status_code == 200 and r.json()["verified"] is True
    finally:
        cast(FastAPI, client.app).dependency_overrides.pop(get_verify_injectables, None)

    client.patch(f"/api/v1/projects/{p['id']}", json={"name": "B"}, headers=_auth_headers(csrf))
    client.delete(f"/api/v1/projects/{p['id']}", headers=_auth_headers(csrf))

    async def _actions() -> list[str]:
        async with get_session_local()() as db:
            rows = (
                (await db.execute(select(AuditLog).order_by(AuditLog.created_at))).scalars().all()
            )
            return [r.action for r in rows]

    actions = asyncio.run(_actions())
    assert "project.create" in actions
    assert "project.verify.failure" in actions
    assert "project.verify.success" in actions
    assert "project.update" in actions
    assert "project.delete" in actions

    # token never in audit
    async def _dump() -> str:
        async with get_session_local()() as db:
            rows = (await db.execute(select(AuditLog))).scalars().all()
            return "\n".join(f"{r.action}|{r.target}|{r.ip}" for r in rows)

    assert token not in asyncio.run(_dump())


@pytest.mark.asyncio
async def test_parallel_create_same_domain_returns_409_not_500(client: TestClient) -> None:
    _, csrf = _register_and_login(client, email="race@example.com")
    app = cast(FastAPI, client.app)
    transport = httpx2.ASGITransport(app=app)
    headers = _auth_headers(csrf)
    headers["Cookie"] = client.headers.get("cookie", "")  # not needed; use client cookies
    # Extract cookies from testclient
    cookies = dict(client.cookies)
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://testserver", cookies=cookies
    ) as ac:

        async def create_one(i: int) -> httpx2.Response:
            return await ac.post(
                "/api/v1/projects",
                json={"name": f"Race {i}", "domain": "race.example.com"},
                headers={"X-CSRF-Token": csrf, "Origin": "http://testserver"},
            )

        responses = await asyncio.gather(*[create_one(i) for i in range(12)])
    codes = [r.status_code for r in responses]
    assert codes.count(201) == 1, codes
    assert all(c in (201, 409) for c in codes), codes
    for r in responses:
        if r.status_code == 409:
            assert r.json()["error"]["code"] == "PROJECT_EXISTS"


def test_project_name_whitespace_only_rejected_on_create_and_update(client: TestClient) -> None:
    _, csrf = _register_and_login(client, email="spaces@example.com")
    r = client.post(
        "/api/v1/projects",
        json={"name": "   ", "domain": "spaces.example.com"},
        headers=_auth_headers(csrf),
    )
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"

    p = _create_project(client, csrf, name="Valid", domain="valid-spaces.example.com")
    r = client.patch(
        f"/api/v1/projects/{p['id']}",
        json={"name": " \t  "},
        headers=_auth_headers(csrf),
    )
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_verify_unexpected_exception_logs_type_only(client: TestClient) -> None:
    from app.modules.projects.router import get_verify_injectables

    _, csrf = _register_and_login(client, email="logexc@example.com")
    p = _create_project(client, csrf, name="L", domain="logexc.example.com")
    token = p["verification_token"]

    class BoomResolver(FakeResolver):
        async def resolve_txt(self, hostname: str) -> list[str]:
            raise RuntimeError(f"secret-token={token} domain-body")

    cast(FastAPI, client.app).dependency_overrides[get_verify_injectables] = lambda: (
        BoomResolver(),
        None,
    )
    try:
        records: list[logging.LogRecord] = []

        class _Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record)

        handler = _Capture(logging.WARNING)
        target_logger = logging.getLogger("app.modules.projects.service")
        old_level = target_logger.level
        old_disabled = target_logger.disabled
        old_propagate = target_logger.propagate
        old_global_disable = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        target_logger.setLevel(logging.WARNING)
        target_logger.disabled = False
        target_logger.propagate = True
        target_logger.addHandler(handler)
        try:
            r = client.post(
                f"/api/v1/projects/{p['id']}/verify",
                json={"method": "dns"},
                headers=_auth_headers(csrf),
            )
        finally:
            target_logger.removeHandler(handler)
            target_logger.setLevel(old_level)
            target_logger.disabled = old_disabled
            target_logger.propagate = old_propagate
            logging.disable(old_global_disable)
        assert r.status_code == 200
        assert r.json()["verified"] is False
        messages = [record.getMessage() for record in records]
        assert any("RuntimeError" in m for m in messages)
        joined = "\n".join(messages)
        assert token not in joined
        assert "secret-token" not in joined
        assert "domain-body" not in joined
    finally:
        cast(FastAPI, client.app).dependency_overrides.pop(get_verify_injectables, None)


def test_alembic_no_path_separator_deprecation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import warnings

    db_file = tmp_path / "mig2.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("APP_URL", "http://testserver")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("ALLOWED_HOSTS", "testserver,localhost,127.0.0.1")
    get_settings.cache_clear()

    cfg = Config("alembic.ini")
    cfg.set_main_option("script_location", "migrations")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        command.upgrade(cfg, "0003_phase5_projects")
    messages = [str(w.message) for w in caught]
    assert not any("path_separator" in m for m in messages), messages
    get_settings.cache_clear()
