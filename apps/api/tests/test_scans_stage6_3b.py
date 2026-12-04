from __future__ import annotations

import asyncio
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# mypy: disable-error-code="no-untyped-def,no-untyped-call"
from pathlib import Path
from types import TracebackType
from typing import Any

import httpx2
import pytest
from sqlalchemy import text

from app.db.session import get_session_local
from app.modules.scans.worker import execute_scan, worker_loop
from app.scanner.engine import ScanRunHooks


def _utc_now() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class FakeResolver:
    def __init__(self, *, ips: list[str] | None = None, txt: list[str] | None = None):
        self._ips = ips or ["93.184.216.34"]
        self._txt = txt or []

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self._ips)

    async def resolve_txt(self, hostname: str) -> list[str]:
        return list(self._txt)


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
    ):
        return await self._backend.connect_tcp(  # type: ignore[attr-defined]
            self._pinned_ip,
            self._pinned_port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options=None
    ):
        raise RuntimeError("not used")


class _Stream(httpx2.AsyncByteStream):
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self) -> Any:
        async for chunk in self._stream:
            yield bytes(chunk)

    async def aclose(self) -> None:
        aclose = getattr(self._stream, "aclose", None)
        if callable(aclose):
            await aclose()


class _LocalHTTPTransport(httpx2.AsyncBaseTransport):
    def __init__(
        self, *, pinned_ip: str, pinned_port: int, ssl_context: ssl.SSLContext | None = None
    ) -> None:
        import httpcore2

        backend = httpcore2.AnyIOBackend()
        self._pool = httpcore2.AsyncConnectionPool(
            ssl_context=ssl_context or ssl.create_default_context(),
            max_connections=10,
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


class _Handler(BaseHTTPRequestHandler):
    server_version = "TestServer"
    sys_version = ""
    response_status = 200
    response_headers: list[tuple[str, str]] = [("Content-Type", "text/plain")]
    response_body = b"ok"
    request_paths: list[str] = []

    def version_string(self) -> str:  # noqa: D401
        return ""  # suppress default Server header; tests add it explicitly if needed

    def date_time_string(self, timestamp: float | None = None) -> str:
        return ""

    def do_GET(self) -> None:  # noqa: N802
        type(self).request_paths.append(self.path)
        self.send_response(self.response_status)
        for k, v in self.response_headers:
            self.send_header(k, v)
        body = self.response_body
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:  # noqa: A002
        return


def _start_http_server(handler: type[_Handler]) -> tuple[ThreadingHTTPServer, int]:
    handler.request_paths = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, int(srv.server_address[1])


def _start_https_server(
    handler: type[_Handler], *, cert: str, key: str
) -> tuple[ThreadingHTTPServer, int]:
    handler.request_paths = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, int(srv.server_address[1])


def _make_cert(tmp_path: Any, dns_names: list[str] | None = None) -> tuple[str, str]:
    import subprocess

    dns_names = dns_names or ["example.com"]
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    try:
        import datetime as dt

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])])
        cert_obj = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(k.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(dt.datetime.now(dt.UTC) - dt.timedelta(days=1))
            .not_valid_after(dt.datetime.now(dt.UTC) + dt.timedelta(days=30))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names]), critical=False
            )
            .sign(k, hashes.SHA256())
        )
        key.write_bytes(
            k.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        cert.write_bytes(cert_obj.public_bytes(serialization.Encoding.PEM))
        return str(cert), str(key)
    except Exception:  # noqa: S110
        pass
    san = ",".join(f"DNS:{n}" for n in dns_names)
    subprocess.check_call(  # noqa: S607
        [  # noqa: S607
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "30",
            "-nodes",
            "-subj",
            f"/CN={dns_names[0]}",
            "-addext",
            f"subjectAltName={san}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )  # noqa: S607
    return str(cert), str(key)


async def _seed_verified_project(domain: str = "example.com", token: str = "tok123") -> None:
    session_local = get_session_local()
    async with session_local() as db:
        now = _utc_now()
        await db.execute(
            text(
                "INSERT OR IGNORE INTO users (id,email,name,password_hash,theme,notify_scan,notify_findings,terms_accepted_at,created_at) VALUES ('u1','u1@example.com','U','x','dark',1,1,:now,:now)"
            ),
            {"now": now},
        )
        await db.execute(
            text(
                "INSERT OR IGNORE INTO projects (id,owner_id,name,domain,verification_token,created_at,verified_at) VALUES ('p1','u1','P',:domain,:token,:now,:now)"
            ),
            {"domain": domain, "token": token, "now": now},
        )
        await db.commit()


async def _insert_running_scan(
    scan_id: str = "s1", project_id: str = "p1", path: str = "/"
) -> None:
    session_local = get_session_local()
    async with session_local() as db:
        now = _utc_now()
        await db.execute(
            text(
                "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at,started_at,heartbeat_at) VALUES (:id,:pid,:path,'running',0,0,:now,:now,:now,:now)"
            ),
            {"id": scan_id, "pid": project_id, "path": path, "now": now},
        )
        await db.commit()


def _make_transport_factory(
    http_port: int | None, https_port: int | None, ssl_ctx: ssl.SSLContext | None = None
):
    def factory(*, pinned_ip: str, host: str, port: int, scheme: str):
        if scheme == "https":
            assert https_port is not None
            ctx = ssl_ctx or ssl.create_default_context()
            return _LocalHTTPTransport(
                pinned_ip="127.0.0.1", pinned_port=https_port, ssl_context=ctx
            )
        assert http_port is not None
        return _LocalHTTPTransport(pinned_ip="127.0.0.1", pinned_port=http_port)

    return factory


def _default_https_headers(extra: list[tuple[str, str]] | None = None) -> list[tuple[str, str]]:
    headers = [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ("Content-Security-Policy", "default-src 'self'"),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
    ]
    if extra:
        headers.extend(extra)
    return headers


@pytest.mark.asyncio
async def test_e2e_local_https_scan(tmp_path):
    cert, key = _make_cert(tmp_path)
    trust_ctx = ssl.create_default_context(cafile=cert)

    class HTTPS(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):  # noqa: N802
            type(self).request_paths.append(self.path)
            if self.path == "/.well-known/security.txt":
                body = b"Contact: mailto:sec@example.com\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"<html>ok</html>"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class HTTP(_Handler):
        def do_GET(self):  # noqa: N802
            type(self).request_paths.append(self.path)
            self.send_response(301)
            self.send_header("Location", "https://example.com/")
            self.send_header("Content-Length", "0")
            self.end_headers()

    https_srv, https_port = _start_https_server(HTTPS, cert=cert, key=key)
    http_srv, http_port = _start_http_server(HTTP)
    try:
        await _seed_verified_project(domain="example.com", token="tok123")
        await _insert_running_scan("s1", "p1", "/")
        hooks = ScanRunHooks(
            resolver=FakeResolver(txt=["cybershield-verify=tok123"]),
            transport_factory=_make_transport_factory(http_port, https_port, trust_ctx),
            tls_context_factory=lambda host: trust_ctx,
            tls_port=https_port,
            tls_connect_ip="127.0.0.1",
        )
        session_local = get_session_local()
        await execute_scan("s1", session_local, hooks=hooks)

        async with session_local() as db:
            scan = (
                (
                    await db.execute(
                        text("SELECT status, progress, error_code FROM scans WHERE id='s1'")
                    )
                )
                .mappings()
                .first()
            )
            assert scan is not None and scan["status"] == "completed"
            assert scan["progress"] == 100
            assert scan["error_code"] is None
            checks = (
                await db.execute(
                    text(
                        "SELECT check_id, outcome FROM scan_checks WHERE scan_id='s1' ORDER BY check_id"
                    )
                )
            ).fetchall()
            outcomes = {r[0]: r[1] for r in checks}
            assert outcomes["TLS-001"] == "passed"
            assert outcomes["TLS-003"] == "passed"
            assert outcomes["HDR-001"] == "passed"
            assert outcomes["INF-002"] == "passed"
    finally:
        https_srv.shutdown()
        http_srv.shutdown()


async def _run_with_servers(
    tmp_path,
    *,
    https_handler,
    http_handler=None,
    scan_path="/",
    token="tok123",
    domain="example.com",
    extra_hooks=None,
):
    cert, key = _make_cert(tmp_path)
    trust_ctx = ssl.create_default_context(cafile=cert)
    if http_handler is None:

        class HTTP(_Handler):
            def do_GET(self):
                type(self).request_paths.append(self.path)
                self.send_response(301)
                self.send_header("Location", f"https://{domain}{self.path}")
                self.send_header("Content-Length", "0")
                self.end_headers()

        http_handler = HTTP
    https_srv, https_port = _start_https_server(https_handler, cert=cert, key=key)
    http_srv, http_port = _start_http_server(http_handler)
    try:
        await _seed_verified_project(domain=domain, token=token)
        scan_id = f"s-{int(time.time() * 1000)}"
        await _insert_running_scan(scan_id, "p1", scan_path)
        hooks = ScanRunHooks(
            resolver=FakeResolver(txt=[f"cybershield-verify={token}"]),
            transport_factory=_make_transport_factory(http_port, https_port, trust_ctx),
            tls_context_factory=lambda host: trust_ctx,
            tls_port=https_port,
            tls_connect_ip="127.0.0.1",
        )
        if extra_hooks:
            for k, v in extra_hooks.items():
                setattr(hooks, k, v)
        session_local = get_session_local()
        await execute_scan(scan_id, session_local, hooks=hooks)
        async with session_local() as db:
            scan = (
                (
                    await db.execute(
                        text("SELECT status, progress, error_code FROM scans WHERE id=:id"),
                        {"id": scan_id},
                    )
                )
                .mappings()
                .first()
            )
            checks = (
                await db.execute(
                    text(
                        "SELECT check_id, outcome FROM scan_checks WHERE scan_id=:id ORDER BY check_id"
                    ),
                    {"id": scan_id},
                )
            ).fetchall()
            findings = (
                await db.execute(
                    text(
                        "SELECT check_id, evidence, endpoint, subject FROM findings f JOIN finding_occurrences fo ON fo.finding_id=f.id WHERE fo.scan_id=:id"
                    ),
                    {"id": scan_id},
                )
            ).fetchall()
        return scan, {r[0]: r[1] for r in checks}, findings
    finally:
        https_srv.shutdown()
        http_srv.shutdown()


@pytest.mark.asyncio
async def test_check_tls001_fail_on_cert_problem(tmp_path):
    # Use an HTTPS server with a cert for different name (hostname mismatch) by trusting the cert but probing wrong? Easier: create cert for example.com, but tell client to verify; hostname mismatch happens if we probe different domain. We'll use domain "wrong.example".
    cert, key = _make_cert(tmp_path)
    ssl.create_default_context(cafile=cert)

    class HTTPS(_Handler):
        response_headers = _default_https_headers()

    scan, outcomes, _ = await _run_with_servers(
        tmp_path, https_handler=HTTPS, domain="wrong.example"
    )
    # reverify will use DNS TXT against "wrong.example" and FakeResolver returns token for any host - ok
    assert outcomes["TLS-001"] == "failed"
    # other HTTPS checks should be skipped
    for cid in [
        "HDR-001",
        "HDR-002",
        "HDR-003",
        "HDR-004",
        "HDR-005",
        "CKE-001",
        "INF-001",
        "INF-002",
    ]:
        assert outcomes[cid] == "skipped"


@pytest.mark.asyncio
async def test_check_tls003_fail_when_http_serves_content(tmp_path):
    class HTTPS(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):
            type(self).request_paths.append(self.path)
            body = b"ok"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class HTTP(_Handler):
        def do_GET(self):
            type(self).request_paths.append(self.path)
            body = b"plain"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    scan, outcomes, _ = await _run_with_servers(tmp_path, https_handler=HTTPS, http_handler=HTTP)
    assert outcomes["TLS-003"] == "failed"


@pytest.mark.asyncio
async def test_check_tls003_skipped_when_port80_closed(tmp_path):
    cert, key = _make_cert(tmp_path)
    trust_ctx = ssl.create_default_context(cafile=cert)

    class HTTPS(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):
            type(self).request_paths.append(self.path)
            if self.path == "/.well-known/security.txt":
                body = b"Contact: mailto:a@b.com\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"ok"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    https_srv, https_port = _start_https_server(HTTPS, cert=cert, key=key)
    # no HTTP server; use closed port
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    http_port = closed.getsockname()[1]
    closed.close()
    try:
        await _seed_verified_project(domain="example.com", token="tok123")
        await _insert_running_scan("s80", "p1", "/")
        hooks = ScanRunHooks(
            resolver=FakeResolver(txt=["cybershield-verify=tok123"]),
            transport_factory=_make_transport_factory(http_port, https_port, trust_ctx),
            tls_context_factory=lambda host: trust_ctx,
            tls_port=https_port,
            tls_connect_ip="127.0.0.1",
        )
        session_local = get_session_local()
        await execute_scan("s80", session_local, hooks=hooks)
        async with session_local() as db:
            row = (
                await db.execute(
                    text(
                        "SELECT outcome FROM scan_checks WHERE scan_id='s80' AND check_id='TLS-003'"
                    )
                )
            ).first()
            assert row is not None and row[0] == "skipped"
    finally:
        https_srv.shutdown()


@pytest.mark.asyncio
async def test_hdr001_max_age_zero_fails(tmp_path):
    class HTTPS(_Handler):
        response_headers = [
            ("Strict-Transport-Security", "max-age=0"),
            ("Content-Security-Policy", "default-src 'self'"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
        ]

    scan, outcomes, _ = await _run_with_servers(tmp_path, https_handler=HTTPS)
    assert outcomes["HDR-001"] == "failed"


@pytest.mark.asyncio
async def test_hdr002_csp_report_only_does_not_count(tmp_path):
    class HTTPS(_Handler):
        response_headers = [
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy-Report-Only", "default-src 'self'"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
        ]

    scan, outcomes, _ = await _run_with_servers(tmp_path, https_handler=HTTPS)
    assert outcomes["HDR-002"] == "failed"


@pytest.mark.asyncio
async def test_hdr003_xfo_must_be_deny_or_sameorigin(tmp_path):
    class HTTPS(_Handler):
        response_headers = [
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'"),
            ("X-Frame-Options", "ALLOW-FROM https://x"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
        ]

    scan, outcomes, _ = await _run_with_servers(tmp_path, https_handler=HTTPS)
    assert outcomes["HDR-003"] == "failed"


@pytest.mark.asyncio
async def test_inf001_fails_only_on_version_number(tmp_path):
    class HTTPS(_Handler):
        response_headers = _default_https_headers([("Server", "nginx/1.18.0")])

    scan, outcomes, _ = await _run_with_servers(tmp_path, https_handler=HTTPS)
    assert outcomes["INF-001"] == "failed"

    # no version number -> pass
    class HTTPS2(_Handler):
        response_headers = _default_https_headers([("Server", "nginx")])

    scan2, outcomes2, _ = await _run_with_servers(tmp_path, https_handler=HTTPS2)
    assert outcomes2["INF-001"] == "passed"


@pytest.mark.asyncio
async def test_inf002_requires_200_with_contact(tmp_path):
    class HTTPS(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):
            type(self).request_paths.append(self.path)
            if self.path == "/.well-known/security.txt":
                body = b"Policy: https://example.com\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"ok"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    scan, outcomes, _ = await _run_with_servers(tmp_path, https_handler=HTTPS)
    assert outcomes["INF-002"] == "failed"

    class HTTPS404(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):
            type(self).request_paths.append(self.path)
            if self.path == "/.well-known/security.txt":
                body = b"no"
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"ok"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    scan2, outcomes2, _ = await _run_with_servers(tmp_path, https_handler=HTTPS404)
    assert outcomes2["INF-002"] == "failed"


@pytest.mark.asyncio
async def test_cke001_no_cookies_pass_and_secret_not_stored(tmp_path):
    secret = "SECRET_COOKIE_VALUE_123"

    class HTTPS(_Handler):
        response_headers = _default_https_headers(
            [("Set-Cookie", f"session={secret}; Secure; HttpOnly; SameSite=Lax")]
        )

    scan, outcomes, findings = await _run_with_servers(tmp_path, https_handler=HTTPS)
    # cookie has all flags -> passed
    assert outcomes["CKE-001"] == "passed"

    # no finding, but ensure no SECRET in any stored evidence/check? checks have no evidence in scan_checks table, evidence is in findings/occurrences; passed means no finding.
    # run again with missing flags to create a finding
    class HTTPSBad(_Handler):
        response_headers = _default_https_headers([("Set-Cookie", f"session={secret}; Path=/")])

    scan2, outcomes2, findings2 = await _run_with_servers(tmp_path, https_handler=HTTPSBad)
    assert outcomes2["CKE-001"] == "failed"
    assert findings2
    for f in findings2:
        assert "SECRET_COOKIE_VALUE_123" not in str(f[1])
        assert "SECRET" not in str(f[1])


@pytest.mark.asyncio
async def test_hostile_response_evidence_sanitized(tmp_path):
    huge = "A" * 20000
    html_hdr = "<script>alert(1)</script>" + "B" * 2000

    class HTTPS(_Handler):
        response_headers = [
            ("Strict-Transport-Security", "max-age=0" + "C" * 2000),
            ("Content-Security-Policy-Report-Only", "default-src 'self'"),
            ("X-Frame-Options", html_hdr),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Server", "nginx/" + huge),
        ]

        def do_GET(self):
            type(self).request_paths.append(self.path)
            if self.path == "/.well-known/security.txt":
                body = ("Contact: " + "\x00\x01\x02" + "<b>x</b>\n" + "D" * 5000).encode(
                    "utf-8", errors="ignore"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            # invalid UTF-8 body
            body = b"\xff\xfe" + b"E" * 200
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    scan, outcomes, findings = await _run_with_servers(tmp_path, https_handler=HTTPS)
    session_local = get_session_local()
    async with session_local() as db:
        rows = (
            await db.execute(
                text(
                    "SELECT evidence FROM finding_occurrences WHERE scan_id IN (SELECT id FROM scans)"
                )
            )
        ).fetchall()
        for r in rows:
            ev = str(r[0] or "")
            assert len(ev) <= 500
            assert "<" not in ev and ">" not in ev
            assert "\x00" not in ev
            assert "\x01" not in ev and "\x02" not in ev
    assert scan["status"] == "completed"


@pytest.mark.asyncio
async def test_cancel_during_scan(tmp_path):
    cert, key = _make_cert(tmp_path)
    trust_ctx = ssl.create_default_context(cafile=cert)

    class HTTPS(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):
            type(self).request_paths.append(self.path)
            time.sleep(0.2)
            if self.path == "/.well-known/security.txt":
                body = b"Contact: mailto:a@b.com\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"ok"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class HTTP(_Handler):
        def do_GET(self):
            type(self).request_paths.append(self.path)
            self.send_response(301)
            self.send_header("Location", "https://example.com/")
            self.send_header("Content-Length", "0")
            self.end_headers()

    https_srv, https_port = _start_https_server(HTTPS, cert=cert, key=key)
    http_srv, http_port = _start_http_server(HTTP)
    try:
        await _seed_verified_project(domain="example.com", token="tok123")
        await _insert_running_scan("scan-cancel", "p1", "/")
        session_local = get_session_local()

        async def _cancel_soon() -> None:
            await asyncio.sleep(0.3)
            async with session_local() as db:
                await db.execute(text("UPDATE scans SET cancel_requested=1 WHERE id='scan-cancel'"))
                await db.commit()

        hooks = ScanRunHooks(
            resolver=FakeResolver(txt=["cybershield-verify=tok123"]),
            transport_factory=_make_transport_factory(http_port, https_port, trust_ctx),
            tls_context_factory=lambda host: trust_ctx,
            tls_port=https_port,
            tls_connect_ip="127.0.0.1",
        )
        task = asyncio.create_task(execute_scan("scan-cancel", session_local, hooks=hooks))
        await _cancel_soon()
        await task
        async with session_local() as db:
            row = (
                await db.execute(text("SELECT status FROM scans WHERE id='scan-cancel'"))
            ).first()
            assert row is not None
            assert row[0] == "cancelled"
    finally:
        https_srv.shutdown()
        http_srv.shutdown()


@pytest.mark.asyncio
async def test_two_scans_run_concurrently(tmp_path):
    cert, key = _make_cert(tmp_path, dns_names=["example.com", "other.example.com"])
    trust_ctx = ssl.create_default_context(cafile=cert)

    class HTTPS(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):
            type(self).request_paths.append(self.path)
            if self.path == "/.well-known/security.txt":
                body = b"Contact: mailto:a@b.com\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"ok"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class HTTP(_Handler):
        def do_GET(self):
            type(self).request_paths.append(self.path)
            host = self.headers.get("Host", "example.com").split(":")[0]
            self.send_response(301)
            self.send_header("Location", f"https://{host}{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()

    https_srv, https_port = _start_https_server(HTTPS, cert=cert, key=key)
    http_srv, http_port = _start_http_server(HTTP)
    try:
        await _seed_verified_project(domain="example.com", token="tok123")
        session_local = get_session_local()
        # add another project
        async with session_local() as db:
            now = _utc_now()
            await db.execute(
                text(
                    "INSERT OR IGNORE INTO projects (id,owner_id,name,domain,verification_token,created_at,verified_at) VALUES ('p2','u1','P2','other.example.com','tok999',:now,:now)"
                ),
                {"now": now},
            )
            await db.commit()
        async with session_local() as db:
            now = _utc_now()
            await db.execute(
                text(
                    "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at) VALUES ('sa','p1','/', 'queued',0,0,:now,:now)"
                ),
                {"now": now},
            )
            await db.execute(
                text(
                    "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at) VALUES ('sb','p2','/', 'queued',0,0,:now,:now)"
                ),
                {"now": now},
            )
            await db.commit()
        hooks = ScanRunHooks(
            resolver=FakeResolver(
                txt=["cybershield-verify=tok123", "cybershield-verify=tok999"],
                ips=["93.184.216.34"],
            ),
            transport_factory=_make_transport_factory(http_port, https_port, trust_ctx),
            tls_context_factory=lambda host: trust_ctx,
            tls_port=https_port,
            tls_connect_ip="127.0.0.1",
        )
        await worker_loop(once=True, hooks=hooks)
        async with session_local() as db:
            rows = (
                await db.execute(text("SELECT id, status FROM scans WHERE id IN ('sa','sb')"))
            ).fetchall()
            statuses = {r[0]: r[1] for r in rows}
            assert statuses.get("sa") == "completed"
            assert statuses.get("sb") == "completed"
    finally:
        https_srv.shutdown()
        http_srv.shutdown()


@pytest.mark.asyncio
async def test_stalled_site_does_not_block_other_scan(tmp_path):
    cert, key = _make_cert(tmp_path, dns_names=["slow.example.com", "fast.example.com"])
    trust_ctx = ssl.create_default_context(cafile=cert)

    class SlowHTTPS(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):
            type(self).request_paths.append(self.path)
            time.sleep(2)
            if self.path == "/.well-known/security.txt":
                body = b"Contact: mailto:a@b.com\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"ok"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class FastHTTPS(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):
            type(self).request_paths.append(self.path)
            if self.path == "/.well-known/security.txt":
                body = b"Contact: mailto:a@b.com\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"ok"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class HTTP(_Handler):
        def do_GET(self):
            type(self).request_paths.append(self.path)
            host = self.headers.get("Host", "slow.example.com").split(":")[0]
            self.send_response(301)
            self.send_header("Location", f"https://{host}{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()

    slow_srv, slow_https = _start_https_server(SlowHTTPS, cert=cert, key=key)
    fast_srv, fast_https = _start_https_server(FastHTTPS, cert=cert, key=key)
    http_srv, http_port = _start_http_server(HTTP)
    try:
        session_local = get_session_local()
        async with session_local() as db:
            now = _utc_now()
            await db.execute(
                text(
                    "INSERT OR IGNORE INTO users (id,email,name,password_hash,theme,notify_scan,notify_findings,terms_accepted_at,created_at) VALUES ('u1','u1@example.com','U','x','dark',1,1,:now,:now)"
                ),
                {"now": now},
            )
            await db.execute(
                text(
                    "INSERT INTO projects (id,owner_id,name,domain,verification_token,created_at,verified_at) VALUES ('ps','u1','S','slow.example.com','toks',:now,:now)"
                ),
                {"now": now},
            )
            await db.execute(
                text(
                    "INSERT INTO projects (id,owner_id,name,domain,verification_token,created_at,verified_at) VALUES ('pf','u1','F','fast.example.com','tokf',:now,:now)"
                ),
                {"now": now},
            )
            await db.execute(
                text(
                    "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at,started_at,heartbeat_at) VALUES ('ss','ps','/','running',0,0,:now,:now,:now,:now)"
                ),
                {"now": now},
            )
            await db.execute(
                text(
                    "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at,started_at,heartbeat_at) VALUES ('sf','pf','/','running',0,0,:now,:now,:now,:now)"
                ),
                {"now": now},
            )
            await db.commit()

        def make_hooks(https_port: int, domain_token: str) -> ScanRunHooks:
            def tf(*, pinned_ip: str, host: str, port: int, scheme: str):
                if scheme == "https":
                    return _LocalHTTPTransport(
                        pinned_ip="127.0.0.1", pinned_port=https_port, ssl_context=trust_ctx
                    )
                return _LocalHTTPTransport(pinned_ip="127.0.0.1", pinned_port=http_port)

            return ScanRunHooks(
                resolver=FakeResolver(txt=[f"cybershield-verify={domain_token}"]),
                transport_factory=tf,
                tls_context_factory=lambda h: trust_ctx,
                tls_port=https_port,
                tls_connect_ip="127.0.0.1",
            )

        slow_hooks = make_hooks(slow_https, "toks")
        fast_hooks = make_hooks(fast_https, "tokf")

        async def run_slow() -> None:
            await execute_scan("ss", session_local, hooks=slow_hooks)

        async def run_fast() -> None:
            await execute_scan("sf", session_local, hooks=fast_hooks)

        t0 = time.monotonic()
        await asyncio.gather(run_slow(), run_fast())
        elapsed = time.monotonic() - t0
        # fast should not be blocked by slow's full duration in a pathological way; both complete
        async with session_local() as db:
            rows = (
                await db.execute(text("SELECT id,status FROM scans WHERE id IN ('ss','sf')"))
            ).fetchall()
            statuses = {r[0]: r[1] for r in rows}
            assert statuses["ss"] in {
                "completed",
                "failed",
            }  # slow may complete or error due to timeouts, but should finish
            assert statuses["sf"] in {"completed", "failed"}
        assert elapsed < 30  # sanity: not serialized to extreme
    finally:
        slow_srv.shutdown()
        fast_srv.shutdown()
        http_srv.shutdown()


@pytest.mark.asyncio
async def test_worker_restart_recovers_stale_scan():
    # Stage 6.1 already covers stale recovery; this ensures it works with 6.3b worker code path.
    session_local = get_session_local()
    async with session_local() as db:
        now = _utc_now()
        await db.execute(
            text(
                "INSERT OR IGNORE INTO users (id,email,name,password_hash,theme,notify_scan,notify_findings,terms_accepted_at,created_at) VALUES ('u1','u1@example.com','U','x','dark',1,1,:now,:now)"
            ),
            {"now": now},
        )
        await db.execute(
            text(
                "INSERT INTO projects (id,owner_id,name,domain,verification_token,created_at,verified_at) VALUES ('p1','u1','P','example.com','tok',:now,:now)"
            ),
            {"now": now},
        )
        old = "2020-01-01T00:00:00Z"
        await db.execute(
            text(
                "INSERT INTO scans (id,project_id,path,status,progress,cancel_requested,authorized_at,created_at,started_at,heartbeat_at) VALUES ('stale','p1','/','running',10,0,:now,:old,:old,:old)"
            ),
            {"now": now, "old": old},
        )
        await db.commit()
    from app.modules.scans.worker import recover_stale_scans

    count = await recover_stale_scans(session_local)
    assert count == 1
    async with session_local() as db:
        row = (
            await db.execute(text("SELECT status,error_code FROM scans WHERE id='stale'"))
        ).first()
        assert row is not None and row[0] == "failed"
        assert row[1] == "WORKER_TIMEOUT"


@pytest.mark.asyncio
async def test_check_id_set_is_exactly_13():
    from app.scanner.checks import ALL_CHECK_IDS

    assert set(ALL_CHECK_IDS) == {
        "TLS-001",
        "TLS-002",
        "TLS-003",
        "HDR-001",
        "HDR-002",
        "HDR-003",
        "HDR-004",
        "HDR-005",
        "CKE-001",
        "CKE-002",
        "CKE-003",
        "INF-001",
        "INF-002",
    }
    assert len(ALL_CHECK_IDS) == 13


@pytest.mark.asyncio
async def test_finished_scan_has_exactly_13_check_rows(tmp_path):
    cert, key = _make_cert(tmp_path)
    trust_ctx = ssl.create_default_context(cafile=cert)

    class HTTPS(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):
            type(self).request_paths.append(self.path)
            if self.path == "/.well-known/security.txt":
                body = b"Contact: mailto:a@b.com\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"ok"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class HTTP(_Handler):
        def do_GET(self):
            type(self).request_paths.append(self.path)
            self.send_response(301)
            self.send_header("Location", "https://example.com/")
            self.send_header("Content-Length", "0")
            self.end_headers()

    https_srv, https_port = _start_https_server(HTTPS, cert=cert, key=key)
    http_srv, http_port = _start_http_server(HTTP)
    try:
        await _seed_verified_project(domain="example.com", token="tok123")
        await _insert_running_scan("s13", "p1", "/")
        hooks = ScanRunHooks(
            resolver=FakeResolver(txt=["cybershield-verify=tok123"]),
            transport_factory=_make_transport_factory(http_port, https_port, trust_ctx),
            tls_context_factory=lambda host: trust_ctx,
            tls_port=https_port,
            tls_connect_ip="127.0.0.1",
        )
        session_local = get_session_local()
        await execute_scan("s13", session_local, hooks=hooks)
        async with session_local() as db:
            rows = (
                await db.execute(
                    text("SELECT check_id FROM scan_checks WHERE scan_id='s13' ORDER BY check_id")
                )
            ).fetchall()
            ids = [r[0] for r in rows]
            assert len(ids) == 13
            assert set(ids) == {
                "TLS-001",
                "TLS-002",
                "TLS-003",
                "HDR-001",
                "HDR-002",
                "HDR-003",
                "HDR-004",
                "HDR-005",
                "CKE-001",
                "CKE-002",
                "CKE-003",
                "INF-001",
                "INF-002",
            }
    finally:
        https_srv.shutdown()
        http_srv.shutdown()


@pytest.mark.asyncio
async def test_tls002_pass_fail_skipped(tmp_path):
    # pass: cert valid, days_left >= 30 (default _make_cert makes 30 days, so >=30; may be 29 depending on timing - make 60 days)
    cert, key = _make_cert(tmp_path, dns_names=["example.com"])
    # remake with longer validity by patching? easier: use existing _make_cert which sets 30 days; days_left could be 29. Let's create a cert with 60 days.
    # quick: just create via cryptography directly
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    cert_obj = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.UTC) - dt.timedelta(days=1))
        .not_valid_after(dt.datetime.now(dt.UTC) + dt.timedelta(days=60))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), critical=False)
        .sign(k, hashes.SHA256())
    )
    Path(key).write_bytes(
        k.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    Path(cert).write_bytes(cert_obj.public_bytes(serialization.Encoding.PEM))
    trust_ctx = ssl.create_default_context(cafile=cert)

    class HTTPS(_Handler):
        response_headers = _default_https_headers()

        def do_GET(self):
            type(self).request_paths.append(self.path)
            if self.path == "/.well-known/security.txt":
                body = b"Contact: a@b.com\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"ok"
            self.send_response(200)
            for k, v in self.response_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class HTTP(_Handler):
        def do_GET(self):
            type(self).request_paths.append(self.path)
            self.send_response(301)
            self.send_header("Location", "https://example.com/")
            self.send_header("Content-Length", "0")
            self.end_headers()

    https_srv, https_port = _start_https_server(HTTPS, cert=cert, key=key)
    http_srv, http_port = _start_http_server(HTTP)
    try:
        await _seed_verified_project(domain="example.com", token="tok123")
        await _insert_running_scan("tls2p", "p1", "/")
        hooks = ScanRunHooks(
            resolver=FakeResolver(txt=["cybershield-verify=tok123"]),
            transport_factory=_make_transport_factory(http_port, https_port, trust_ctx),
            tls_context_factory=lambda host: trust_ctx,
            tls_port=https_port,
            tls_connect_ip="127.0.0.1",
        )
        await execute_scan("tls2p", get_session_local(), hooks=hooks)
        sl = get_session_local()
        async with sl() as db:
            row = (
                await db.execute(
                    text(
                        "SELECT outcome FROM scan_checks WHERE scan_id='tls2p' AND check_id='TLS-002'"
                    )
                )
            ).first()
            assert row is not None and row[0] == "passed"
    finally:
        https_srv.shutdown()
        http_srv.shutdown()

    # fail: expires within 30 days
    cert2 = tmp_path / "cert2.pem"
    key2 = tmp_path / "key2.pem"
    k2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    cert_obj2 = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(k2.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.UTC) - dt.timedelta(days=1))
        .not_valid_after(dt.datetime.now(dt.UTC) + dt.timedelta(days=10))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), critical=False)
        .sign(k2, hashes.SHA256())
    )
    key2.write_bytes(
        k2.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    cert2.write_bytes(cert_obj2.public_bytes(serialization.Encoding.PEM))
    trust_ctx2 = ssl.create_default_context(cafile=str(cert2))
    https_srv2, https_port2 = _start_https_server(HTTPS, cert=str(cert2), key=str(key2))
    http_srv2, http_port2 = _start_http_server(HTTP)
    try:
        await _seed_verified_project(domain="example.com", token="tok123")
        await _insert_running_scan("tls2f", "p1", "/")
        hooks = ScanRunHooks(
            resolver=FakeResolver(txt=["cybershield-verify=tok123"]),
            transport_factory=_make_transport_factory(http_port2, https_port2, trust_ctx2),
            tls_context_factory=lambda host: trust_ctx2,
            tls_port=https_port2,
            tls_connect_ip="127.0.0.1",
        )
        await execute_scan("tls2f", get_session_local(), hooks=hooks)
        sl = get_session_local()
        async with sl() as db:
            row = (
                await db.execute(
                    text(
                        "SELECT outcome FROM scan_checks WHERE scan_id='tls2f' AND check_id='TLS-002'"
                    )
                )
            ).first()
            assert row is not None and row[0] == "failed"
    finally:
        https_srv2.shutdown()
        http_srv2.shutdown()

    # skipped: no cert info (unreachable) - use closed port
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    dead = https_port = closed.getsockname()[1]
    closed.close()
    # but we need a working scan otherwise; easier to just check directly via engine behavior by making probe unreachable
    await _seed_verified_project(domain="example.com", token="tok123")
    await _insert_running_scan("tls2s", "p1", "/")
    # use a bad tls port but working http? No, https fetch will also fail. Simpler: call check directly not needed; use engine with unreachable tls.
    # Build a scenario: tls probe unreachable -> TLS-002 skipped. We'll use tls_connect_ip to closed port.
    https_srv3, https_port3 = _start_https_server(HTTPS, cert=str(cert2), key=str(key2))
    http_srv3, http_port3 = _start_http_server(HTTP)
    try:
        hooks = ScanRunHooks(
            resolver=FakeResolver(txt=["cybershield-verify=tok123"]),
            transport_factory=_make_transport_factory(http_port3, https_port3, trust_ctx2),
            tls_context_factory=lambda host: trust_ctx2,
            tls_port=dead,
            tls_connect_ip="127.0.0.1",
        )
        await execute_scan("tls2s", get_session_local(), hooks=hooks)
        sl = get_session_local()
        async with sl() as db:
            row = (
                await db.execute(
                    text(
                        "SELECT outcome FROM scan_checks WHERE scan_id='tls2s' AND check_id='TLS-002'"
                    )
                )
            ).first()
            assert row is not None and row[0] == "skipped"
    finally:
        https_srv3.shutdown()
        http_srv3.shutdown()


@pytest.mark.asyncio
async def test_cke002_likely_session_cookie_httponly(tmp_path):
    # no cookies -> passed
    class HTTPS(_Handler):
        response_headers = _default_https_headers()

    scan, outcomes, _ = await _run_with_servers(tmp_path, https_handler=HTTPS)
    assert outcomes["CKE-002"] == "passed"

    # likely session cookie missing HttpOnly -> failed, evidence has name+flags only
    secret = "SECRET_VALUE"

    class HTTPSBad(_Handler):
        response_headers = _default_https_headers(
            [("Set-Cookie", f"sessionid={secret}; Secure; SameSite=Lax")]
        )

    scan2, outcomes2, findings2 = await _run_with_servers(tmp_path, https_handler=HTTPSBad)
    assert outcomes2["CKE-002"] == "failed"
    cke2 = [f for f in findings2 if f[0] == "CKE-002"]
    assert cke2
    for f in cke2:
        ev = str(f[1])
        assert "SECRET_VALUE" not in ev
        assert "sessionid" in ev

    # likely session cookie with HttpOnly -> passed
    class HTTPSGood(_Handler):
        response_headers = _default_https_headers(
            [("Set-Cookie", f"sessionid={secret}; Secure; HttpOnly; SameSite=Lax")]
        )

    scan3, outcomes3, _ = await _run_with_servers(tmp_path, https_handler=HTTPSGood)
    assert outcomes3["CKE-002"] == "passed"


@pytest.mark.asyncio
async def test_cke003_cookie_missing_samesite(tmp_path):
    # no cookies -> passed
    class HTTPS(_Handler):
        response_headers = _default_https_headers()

    scan, outcomes, _ = await _run_with_servers(tmp_path, https_handler=HTTPS)
    assert outcomes["CKE-003"] == "passed"

    # missing SameSite -> failed
    secret = "SECRET_SAMESITE"

    class HTTPSBad(_Handler):
        response_headers = _default_https_headers(
            [("Set-Cookie", f"sid={secret}; Secure; HttpOnly")]
        )

    scan2, outcomes2, findings2 = await _run_with_servers(tmp_path, https_handler=HTTPSBad)
    assert outcomes2["CKE-003"] == "failed"
    for f in findings2:
        assert "SECRET_SAMESITE" not in str(f[1])

    # has SameSite -> passed
    class HTTPSGood(_Handler):
        response_headers = _default_https_headers(
            [("Set-Cookie", f"sid={secret}; Secure; HttpOnly; SameSite=Strict")]
        )

    scan3, outcomes3, _ = await _run_with_servers(tmp_path, https_handler=HTTPSGood)
    assert outcomes3["CKE-003"] == "passed"
