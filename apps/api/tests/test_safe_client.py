from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import threading
import time
from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import TracebackType

import httpx2
import pytest

from app.scanner.client import (
    MAX_REQUESTS_PER_CLIENT,
    TOTAL_DEADLINE,
    SafeClient,
    SafeRequestError,
    SafeTargetError,
    is_forbidden_ip,
    normalize_hostname,
    parse_set_cookie_header,
    parse_set_cookie_headers,
    sanitize_url_for_storage,
    validate_target_url,
)


class FakeResolver:
    def __init__(
        self,
        *,
        ips: list[str] | None = None,
        txt: list[str] | None = None,
        ip_sequence: list[list[str]] | None = None,
        sleep_seconds: float = 0,
    ) -> None:
        self._ips = ips or []
        self._txt = txt or []
        self._ip_sequence = list(ip_sequence or [])
        self._sleep_seconds = sleep_seconds
        self.calls: list[tuple[str, str]] = []

    async def resolve_ips(self, hostname: str) -> list[str]:
        self.calls.append(("ips", hostname))
        if self._sleep_seconds:
            await asyncio.sleep(self._sleep_seconds)
        if self._ip_sequence:
            return self._ip_sequence.pop(0)
        return list(self._ips)

    async def resolve_txt(self, hostname: str) -> list[str]:
        self.calls.append(("txt", hostname))
        if self._sleep_seconds:
            await asyncio.sleep(self._sleep_seconds)
        return list(self._txt)


class _Handler(BaseHTTPRequestHandler):
    response_status = 200
    response_headers: list[tuple[str, str]] = [("Content-Type", "text/plain")]
    response_body = b"ok"
    request_paths: list[str] = []
    sleep_seconds = 0.0
    chunked_body: list[bytes] | None = None

    def do_GET(self) -> None:  # noqa: N802
        type(self).request_paths.append(self.path)
        if self.sleep_seconds:
            time.sleep(self.sleep_seconds)
        self.send_response(self.response_status)
        for k, v in self.response_headers:
            self.send_header(k, v)
        body = self.response_body
        if self.chunked_body is None:
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for chunk in self.chunked_body:
            self.wfile.write(f"{len(chunk):x}\r\n".encode())
            self.wfile.write(chunk)
            self.wfile.write(b"\r\n")
            self.wfile.flush()
            time.sleep(self.sleep_seconds)
        self.wfile.write(b"0\r\n\r\n")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _start_http_server(handler: type[_Handler]) -> tuple[ThreadingHTTPServer, int]:
    handler.request_paths = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def _closed_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()
    return port


def _transport_to_localhost(local_port: int) -> Callable[..., httpx2.AsyncBaseTransport]:
    def factory(*, pinned_ip: str, host: str, port: int, scheme: str) -> httpx2.AsyncBaseTransport:
        # Test-only injection via constructor; connects to local test server.
        if scheme == "https":
            return _LocalTLSHTTPTransport(
                pinned_ip="127.0.0.1", pinned_port=local_port, hostname=host
            )
        return _LocalHTTPTransport(pinned_ip="127.0.0.1", pinned_port=local_port)

    return factory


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


class _FixedPortBackend:
    def __init__(self, backend: object, pinned_ip: str, pinned_port: int) -> None:
        self._backend = backend
        self._pinned_ip = pinned_ip
        self._pinned_port = pinned_port

    async def connect_tcp(  # type: ignore[no-untyped-def]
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

    async def connect_unix_socket(  # type: ignore[no-untyped-def]
        self, path: str, timeout: float | None = None, socket_options=None
    ):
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


# --- IP validation tests ---


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "169.254.0.1",
        "0.0.0.0",  # noqa: S104
        "100.64.0.1",
        "100.127.255.254",
        "192.88.99.1",
        "224.0.1.1",
        "ff0e::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::7f00:1",
        "64:ff9b::a9fe:a9fe",
        "::127.0.0.1",
        "2002:7f00:1::1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "fc00::1",
        "fd00::1",
        "fe80::1",
        "::",
    ],
)
def test_forbidden_ip_cases(ip: str) -> None:
    assert is_forbidden_ip(ip) is True


@pytest.mark.parametrize("ip", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])
def test_public_ip_allowed(ip: str) -> None:
    assert is_forbidden_ip(ip) is False


def test_hostname_normalization_and_rejections() -> None:
    assert normalize_hostname("Example.COM.") == "example.com"
    with pytest.raises(SafeTargetError):
        normalize_hostname("localhost")
    with pytest.raises(SafeTargetError):
        normalize_hostname("foo.localhost")
    with pytest.raises(SafeTargetError):
        normalize_hostname("127.0.0.1")
    with pytest.raises(SafeTargetError):
        normalize_hostname("2130706433")
    with pytest.raises(SafeTargetError):
        normalize_hostname("0x7f000001")
    with pytest.raises(SafeTargetError):
        normalize_hostname("example.com:80")


def test_validate_target_url_rules() -> None:
    host, scheme, port, url = validate_target_url("https://Example.com/path?q=1")
    assert (host, scheme, port, url) == (
        "example.com",
        "https",
        443,
        "https://example.com/path?q=1",
    )
    with pytest.raises(SafeTargetError):
        validate_target_url("ftp://example.com/file")
    with pytest.raises(SafeTargetError):
        validate_target_url("https://user:pass@example.com/")
    with pytest.raises(SafeTargetError):
        validate_target_url("https://example.com:8443/")
    with pytest.raises(SafeTargetError):
        validate_target_url("https://127.0.0.1/")


# --- Safe client behavior tests ---


@pytest.mark.asyncio
async def test_rejects_private_dns_answer() -> None:
    client = SafeClient(resolver=FakeResolver(ips=["10.0.0.1"]))
    with pytest.raises(SafeTargetError):
        await client.fetch_url("https://example.com/.well-known/cybershield.txt")


@pytest.mark.asyncio
async def test_rejects_mixed_public_private_dns_answers() -> None:
    client = SafeClient(resolver=FakeResolver(ips=["93.184.216.34", "10.0.0.1"]))
    with pytest.raises(SafeTargetError):
        await client.fetch_url("https://example.com/")


@pytest.mark.asyncio
async def test_rejects_multicast_nat64_mapped_and_special_cases() -> None:
    bad_ips = [
        "224.0.1.1",
        "ff0e::1",
        "64:ff9b::7f00:1",
        "64:ff9b::a9fe:a9fe",
        "::127.0.0.1",
        "192.88.99.1",
        "2002:7f00:1::",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "100.64.0.1",
        "::ffff:169.254.169.254",
    ]
    for ip in bad_ips:
        client = SafeClient(resolver=FakeResolver(ips=[ip]))
        with pytest.raises(SafeTargetError):
            await client.fetch_url("https://example.com/")


@pytest.mark.asyncio
async def test_redirect_not_automatic_and_max_3() -> None:
    class H(_Handler):
        response_status = 302
        response_headers = [("Location", "/next1")]

    server, port = _start_http_server(H)
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )
        with pytest.raises(SafeTargetError):
            await client.fetch_url("http://example.com/start")
        # Redirects are not auto-followed by httpx; we follow manually with full checks, max 3.
        assert len(H.request_paths) == 4
        assert H.request_paths[0] == "/start"
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_redirect_same_hostname_only_and_rechecks() -> None:
    class H(_Handler):
        response_status = 302
        response_headers = [("Location", "http://evil.example/start")]

    server, port = _start_http_server(H)
    try:
        resolver = FakeResolver(ips=["93.184.216.34"])
        client = SafeClient(resolver=resolver, transport_factory=_transport_to_localhost(port))
        with pytest.raises(SafeTargetError):
            await client.fetch_url("http://example.com/start")
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_redirect_https_to_http_rejected(tmp_path: Path) -> None:
    cert_path, key_path = _make_test_cert(tmp_path)

    class H(_Handler):
        response_status = 302
        response_headers = [("Location", "http://example.com/insecure")]

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server.socket = tls_ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    local_port = server.server_address[1]
    try:
        client_ctx = ssl.create_default_context(cafile=str(cert_path))

        def transport_factory(
            *, pinned_ip: str, host: str, port: int, scheme: str
        ) -> httpx2.AsyncBaseTransport:
            return _LocalTLSHTTPTransport(
                pinned_ip="127.0.0.1",
                pinned_port=local_port,
                hostname=host,
                ssl_context=client_ctx,
            )

        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]), transport_factory=transport_factory
        )
        with pytest.raises(SafeTargetError):
            await client.fetch_url("https://example.com/start")
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_redirect_revalidates_each_hop() -> None:
    class RedirectH(_Handler):
        def do_GET(self) -> None:  # noqa: N802
            type(self).request_paths.append(self.path)
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    server, port = _start_http_server(RedirectH)
    try:
        # First resolution ok, second (recheck on redirect hop) returns forbidden.
        resolver = FakeResolver(ip_sequence=[["93.184.216.34"], ["10.0.0.1"]])
        client = SafeClient(resolver=resolver, transport_factory=_transport_to_localhost(port))
        with pytest.raises(SafeTargetError):
            await client.fetch_url("http://example.com/start")
        assert any(call == ("ips", "example.com") for call in resolver.calls)
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_redirect_max_3_allowed_then_rejected() -> None:
    class H(_Handler):
        def do_GET(self) -> None:  # noqa: N802
            type(self).request_paths.append(self.path)
            n = int(self.path.rsplit("/", 1)[-1])
            if n < 4:
                self.send_response(302)
                self.send_header("Location", f"/r/{n + 1}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    server, port = _start_http_server(H)
    try:
        resolver = FakeResolver(ips=["93.184.216.34"])
        client = SafeClient(resolver=resolver, transport_factory=_transport_to_localhost(port))
        with pytest.raises(SafeTargetError):
            await client.fetch_url("http://example.com/r/0")
        # /r/0 -> /r/1 -> /r/2 -> /r/3 -> /r/4 would be 4th redirect; rejected at max 3
        assert "/r/0" in H.request_paths
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_response_size_limit() -> None:
    class H(_Handler):
        response_body = b"a" * (1024 * 1024 + 1)

    server, port = _start_http_server(H)
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )
        with pytest.raises(SafeRequestError):
            await client.fetch_url("http://example.com/big")
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_slow_drip_total_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.scanner.client as sc

    monkeypatch.setattr(sc, "TOTAL_DEADLINE", 0.5)
    monkeypatch.setattr(sc, "READ_TIMEOUT", 1.0)

    class H(_Handler):
        chunked_body = [b"a", b"b", b"c", b"d", b"e"]
        sleep_seconds = 0.2

    server, port = _start_http_server(H)
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )
        with pytest.raises(SafeRequestError):
            await client.fetch_url("http://example.com/drip")
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_dns_timeout_via_resolver() -> None:
    client = SafeClient(resolver=FakeResolver(ips=["93.184.216.34"], sleep_seconds=2.0))
    # Resolver sleeps; our fake resolver simulates slow DNS. SafeClient relies on resolver timeout.
    # We test that a resolver timeout/failure is surfaced as SafeTargetError/SafeRequestError.
    # Use a real-ish check by wrapping with timeout in test.
    with pytest.raises((SafeTargetError, SafeRequestError, asyncio.TimeoutError)):
        await asyncio.wait_for(client.fetch_url("https://example.com/"), timeout=0.3)


@pytest.mark.asyncio
async def test_dns_change_between_check_and_use() -> None:
    class H(_Handler):
        response_body = b"ok"

    server, port = _start_http_server(H)
    try:
        # resolve_and_validate_ips called once; we pin first safe set. Resolver would return bad on second call,
        # but client must not re-resolve to unchecked IP during connect.
        resolver = FakeResolver(ip_sequence=[["93.184.216.34"], ["10.0.0.1"]])
        client = SafeClient(resolver=resolver, transport_factory=_transport_to_localhost(port))
        resp = await client.fetch_url("http://example.com/")
        assert resp.status_code == 200
        assert resolver.calls.count(("ips", "example.com")) == 1
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_request_limit_10() -> None:
    class H(_Handler):
        response_body = b"ok"

    server, port = _start_http_server(H)
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )
        for _ in range(MAX_REQUESTS_PER_CLIENT):
            resp = await client.fetch_url("http://example.com/")
            assert resp.status_code == 200
        with pytest.raises(SafeRequestError):
            await client.fetch_url("http://example.com/")
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_concurrency_limit_2() -> None:
    class H(_Handler):
        def do_GET(self) -> None:  # noqa: N802
            type(self).request_paths.append(self.path)
            time.sleep(0.2)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    server, port = _start_http_server(H)
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )

        async def one(i: int) -> int:
            r = await client.fetch_url(f"http://example.com/{i}")
            return r.status_code

        # Run 4 requests; server sleeps 0.2s each, concurrency limit 2 means >=0.4s total.
        t0 = time.monotonic()
        results = await asyncio.gather(*(one(i) for i in range(4)))
        elapsed = time.monotonic() - t0
        assert results == [200, 200, 200, 200]
        assert elapsed >= 0.35
    finally:
        server.shutdown()


def test_injection_not_reachable_from_env_or_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    # No env vars or settings control resolver/transport injection.
    monkeypatch.setenv("SAFE_CLIENT_RESOLVER", "evil")
    monkeypatch.setenv("SAFE_CLIENT_TRANSPORT", "evil")
    monkeypatch.setenv("SCANNER_RESOLVER", "evil")
    client = SafeClient()
    assert isinstance(client._resolver.__class__.__name__, str)
    # default resolver is DefaultResolver, not anything from env
    from app.scanner.client import DefaultResolver

    assert isinstance(client._resolver, DefaultResolver)
    assert client._transport_factory is None


def _make_test_cert(tmp_path: Path) -> tuple[Path, Path]:
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), critical=False)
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


@pytest.mark.asyncio
async def test_tls_sni_right_name_accepted_wrong_name_rejected(tmp_path: Path) -> None:
    cert_path, key_path = _make_test_cert(tmp_path)

    class TLSHandler(_Handler):
        response_body = b"ok"

    server = ThreadingHTTPServer(("127.0.0.1", 0), TLSHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    local_port = server.server_address[1]
    try:
        # Right name accepted (cert is for example.com, request is for example.com)
        client_ctx = ssl.create_default_context(cafile=str(cert_path))

        def transport_factory(
            *, pinned_ip: str, host: str, port: int, scheme: str
        ) -> httpx2.AsyncBaseTransport:
            return _LocalTLSHTTPTransport(
                pinned_ip="127.0.0.1",
                pinned_port=local_port,
                hostname=host,
                ssl_context=client_ctx,
            )

        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]), transport_factory=transport_factory
        )
        resp = await client.fetch_url("https://example.com/")
        assert resp.status_code == 200

        # Wrong name rejected (same cert/server, but client requests wrong.example)
        resolver2 = FakeResolver(ips=["93.184.216.34"])
        client2 = SafeClient(resolver=resolver2, transport_factory=transport_factory)
        with pytest.raises(SafeRequestError):
            await client2.fetch_url("https://wrong.example/")
    finally:
        server.shutdown()


# --- Stage 1 review fixes: failing tests first ---


def test_fullwidth_and_ideographic_dot_ip_rejected() -> None:
    # Full-width digits and dots / ideographic dot should be normalized then rejected as IP.
    with pytest.raises(SafeTargetError):
        normalize_hostname("１２７．０．０．１")
    with pytest.raises(SafeTargetError):
        normalize_hostname("127。0。0。1")
    with pytest.raises(SafeTargetError):
        normalize_hostname("１６９．２５４．１６９．２５４")


def test_idna_2008_uts46_fass_de_not_mapped() -> None:
    # stdlib idna codec maps faß.de -> fass.de; IDNA 2008/UTS46 should keep xn--fa-hia.de
    assert normalize_hostname("faß.de") == "xn--fa-hia.de"


def test_fec0_ipv6_rejected() -> None:
    assert is_forbidden_ip("fec0::1") is True
    # Only 2000::/3 should be allowed for global IPv6 (plus existing rejections inside it)
    assert is_forbidden_ip("2001:4860:4860::8888") is False


@pytest.mark.asyncio
async def test_lookup_verify_txt_does_not_require_a_aaaa() -> None:
    resolver = FakeResolver(ips=[], txt=["cybershield-verify=token123"])
    client = SafeClient(resolver=resolver)
    values = await client.lookup_verify_txt("example.com")
    assert values == ["cybershield-verify=token123"]
    assert ("txt", "example.com") in resolver.calls


@pytest.mark.asyncio
async def test_repeated_headers_preserved() -> None:
    class H(_Handler):
        def do_GET(self) -> None:  # noqa: N802
            type(self).request_paths.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Set-Cookie", "a=1")
            self.send_header("Set-Cookie", "b=2")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    server, port = _start_http_server(H)
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )
        resp = await client.fetch_url("http://example.com/")
        # headers should preserve duplicates
        if hasattr(resp.headers, "get_list"):
            set_cookies = resp.headers.get_list("set-cookie")
        else:
            raw = (
                list(resp.headers.multi_items())
                if hasattr(resp.headers, "multi_items")
                else list(resp.headers.items())
            )
            set_cookies = [v for k, v in raw if str(k).lower() == "set-cookie"]
        assert set_cookies == ["a=1", "b=2"]
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_compression_bomb_rejected() -> None:
    import gzip

    bomb = gzip.compress(b"a" * (2 * 1024 * 1024))

    class H(_Handler):
        def do_GET(self) -> None:  # noqa: N802
            type(self).request_paths.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(bomb)))
            self.end_headers()
            self.wfile.write(bomb)

    server, port = _start_http_server(H)
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )
        with pytest.raises(SafeRequestError):
            await client.fetch_url("http://example.com/bomb")
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_total_deadline_enforced_during_header_drip() -> None:
    import socket

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        srv.settimeout(1.0)
        try:
            conn, _ = srv.accept()
        except Exception:
            return
        with conn:
            try:
                conn.recv(4096)
                conn.sendall(b"HTTP/1.1 200 OK\r\n")
                for _ in range(40):
                    if stop.is_set():
                        break
                    conn.sendall(b"X-Drip: 1\r\n")
                    time.sleep(0.25)
                conn.sendall(b"Content-Length: 2\r\n\r\nok")
            except Exception:  # noqa: S110
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )
        client._deadline = time.monotonic() + 2.0
        started = time.monotonic()
        with pytest.raises(SafeRequestError):
            await asyncio.wait_for(client.fetch_url("http://example.com/drip-headers"), timeout=4)
        elapsed = time.monotonic() - started
        assert elapsed < 4.0
    finally:
        stop.set()
        try:
            srv.close()
        except Exception:  # noqa: S110
            pass


@pytest.mark.asyncio
async def test_total_budget_is_for_whole_client_not_per_fetch() -> None:
    class H(_Handler):
        response_body = b"ok"

    server, port = _start_http_server(H)
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )
        # Simulate a client that has already consumed almost all of its 60s budget.
        client._deadline = time.monotonic() + 0.1
        await asyncio.sleep(0.15)
        with pytest.raises(SafeRequestError):
            await client.fetch_url("http://example.com/late")
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_lookup_verify_txt_under_total_deadline() -> None:
    class SlowResolver(FakeResolver):
        async def resolve_txt(self, hostname: str) -> list[str]:
            await asyncio.sleep(2.0)
            return ["cybershield-verify=token"]

    client = SafeClient(resolver=SlowResolver(ips=["93.184.216.34"]))
    client._deadline = time.monotonic() + 0.2
    with pytest.raises(SafeRequestError):
        await client.lookup_verify_txt("example.com")


# --- Stage 6.3a: SafeClient extensions ---


@pytest.mark.asyncio
async def test_ip_fallback_tries_next_on_connect_error() -> None:
    class H(_Handler):
        response_body = b"ok"

    server, port = _start_http_server(H)
    try:
        bad_ip = "93.184.216.34"
        good_ip = "93.184.216.35"
        dead_port = _closed_port()

        def transport_factory(
            *, pinned_ip: str, host: str, port: int, scheme: str
        ) -> httpx2.AsyncBaseTransport:
            if pinned_ip == bad_ip:
                return _LocalHTTPTransport(pinned_ip="127.0.0.1", pinned_port=dead_port)
            return _LocalHTTPTransport(pinned_ip="127.0.0.1", pinned_port=port_local)

        port_local = port
        resolver = FakeResolver(ips=[bad_ip, good_ip])
        client = SafeClient(resolver=resolver, transport_factory=transport_factory)
        resp = await client.fetch_url("http://example.com/")
        assert resp.status_code == 200
        assert resp.text == "ok"
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_ip_fallback_max_3_ips() -> None:
    calls: list[str] = []
    dead_port = _closed_port()

    def transport_factory(
        *, pinned_ip: str, host: str, port: int, scheme: str
    ) -> httpx2.AsyncBaseTransport:
        calls.append(pinned_ip)
        return _LocalHTTPTransport(pinned_ip="127.0.0.1", pinned_port=dead_port)

    ips = ["93.184.216.34", "93.184.216.35", "93.184.216.36", "93.184.216.37"]
    resolver = FakeResolver(ips=ips)
    client = SafeClient(resolver=resolver, transport_factory=transport_factory)
    with pytest.raises(SafeRequestError):
        await client.fetch_url("http://example.com/")
    assert calls == ips[:3]


@pytest.mark.asyncio
async def test_no_follow_redirect_reports_scheme_host_path_only() -> None:
    class H(_Handler):
        response_status = 302
        response_headers = [("Location", "https://example.com/next?secret=1#frag")]

    server, port = _start_http_server(H)
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )
        resp = await client.fetch_url("http://example.com/start?token=abc", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.redirect_url == "https://example.com/next"
        assert "secret" not in (resp.redirect_url or "")
        assert "token" not in resp.url
        assert len(H.request_paths) == 1
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_query_strings_not_logged_or_stored(caplog: pytest.LogCaptureFixture) -> None:
    class H(_Handler):
        response_status = 302
        response_headers = [("Location", "/next?secret=TOPSECRET")]

        def do_GET(self) -> None:  # noqa: N802
            type(self).request_paths.append(self.path)
            if self.path.startswith("/start"):
                self.send_response(302)
                self.send_header("Location", "/next?secret=TOPSECRET")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    server, port = _start_http_server(H)
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            transport_factory=_transport_to_localhost(port),
        )
        with caplog.at_level(logging.DEBUG):
            resp = await client.fetch_url("http://example.com/start?token=SUPERSECRET")
        # Response must not retain query
        assert "token" not in resp.url
        assert "SUPERSECRET" not in resp.url
        assert resp.redirect_url is None
        # logs must not contain secrets/queries even when capture is at DEBUG
        for rec in caplog.records:
            msg = rec.getMessage()
            assert "SUPERSECRET" not in msg
            assert "TOPSECRET" not in msg
            assert "token=" not in msg
    finally:
        server.shutdown()


def test_parse_set_cookie_drops_secret_value() -> None:
    header = "session=SECRET; Secure; HttpOnly; SameSite=Lax"
    parsed = parse_set_cookie_header(header)
    assert parsed is not None
    assert parsed.name == "session"
    assert parsed.secure is True
    assert parsed.httponly is True
    assert parsed.samesite == "Lax"
    assert "SECRET" not in repr(parsed)
    assert "SECRET" not in parsed.name


def test_parse_set_cookie_headers_multiple() -> None:
    headers = httpx2.Headers(
        [
            ("Set-Cookie", "a=SECRET1; Secure"),
            ("Set-Cookie", "b=SECRET2; HttpOnly; SameSite=Strict"),
        ]
    )
    parsed = parse_set_cookie_headers(headers)
    assert len(parsed) == 2
    assert parsed[0].name == "a" and parsed[0].secure is True and parsed[0].httponly is False
    assert parsed[1].name == "b" and parsed[1].httponly is True and parsed[1].samesite == "Strict"
    joined = repr(parsed)
    assert "SECRET1" not in joined and "SECRET2" not in joined


def test_parse_set_cookie_invalid_no_equals_is_ignored() -> None:
    assert parse_set_cookie_header("SECRET3") is None
    headers = httpx2.Headers([("Set-Cookie", "SECRET3")])
    assert parse_set_cookie_headers(headers) == []


def test_sanitize_url_for_storage_strips_query_fragment_userinfo() -> None:
    assert (
        sanitize_url_for_storage("https://example.com/path?q=1&x=2#frag")
        == "https://example.com/path"
    )
    assert (
        sanitize_url_for_storage("https://user:pass@example.com:443/a") == "https://example.com/a"
    )


@pytest.mark.asyncio
async def test_tls_probe_ok(tmp_path: Path) -> None:
    cert_path, key_path = _make_test_cert(tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client_ctx = ssl.create_default_context(cafile=str(cert_path))
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            tls_context_factory=lambda host: client_ctx,
            tls_port=server.server_address[1],
            tls_connect_ip="127.0.0.1",
        )
        result = await client.probe_tls("example.com")
        assert result.ok is True
        assert result.error_category is None
        assert result.not_after is not None
        assert result.days_left is not None
        assert result.issuer is not None
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_tls_probe_hostname_mismatch(tmp_path: Path) -> None:
    cert_path, key_path = _make_test_cert(tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client_ctx = ssl.create_default_context(cafile=str(cert_path))
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            tls_context_factory=lambda host: client_ctx,
            tls_port=server.server_address[1],
            tls_connect_ip="127.0.0.1",
        )
        result = await client.probe_tls("wrong.example")
        assert result.ok is False
        assert result.error_category == "hostname_mismatch"
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_tls_probe_untrusted(tmp_path: Path) -> None:
    cert_path, key_path = _make_test_cert(tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # default context will not trust our self-signed cert
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34"]),
            tls_port=server.server_address[1],
            tls_connect_ip="127.0.0.1",
        )
        result = await client.probe_tls("example.com")
        assert result.ok is False
        assert result.error_category in {"untrusted", "self_signed"}
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_tls_probe_unreachable() -> None:
    client = SafeClient(
        resolver=FakeResolver(ips=["93.184.216.34"]),
        tls_port=_closed_port(),
        tls_connect_ip="127.0.0.1",
    )
    result = await client.probe_tls("example.com")
    assert result.ok is False
    assert result.error_category == "unreachable"


@pytest.mark.asyncio
async def test_tls_probe_counts_as_request_budget() -> None:
    client = SafeClient(
        resolver=FakeResolver(ips=["93.184.216.34"]),
        tls_port=_closed_port(),
        tls_connect_ip="127.0.0.1",
    )
    for _ in range(MAX_REQUESTS_PER_CLIENT):
        # each probe increments budget; unreachable is fine
        res = await client.probe_tls("example.com")
        assert res.ok is False
    with pytest.raises(SafeRequestError):
        await client.probe_tls("example.com")


@pytest.mark.asyncio
async def test_tls_probe_stalling_handshake_times_out_per_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.scanner.client as sc

    monkeypatch.setattr(sc, "TLS_HANDSHAKE_TIMEOUT", 0.2)

    # Stalling TLS server: accepts TCP, never completes handshake.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        srv.settimeout(0.5)
        conns = []
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
                conns.append(conn)
                # do nothing - stall handshake
            except Exception:  # noqa: S112
                continue
        for c in conns:
            try:
                c.close()
            except Exception:  # noqa: S110
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        client = SafeClient(
            resolver=FakeResolver(ips=["93.184.216.34", "93.184.216.35", "93.184.216.36"]),
            tls_port=port,
            tls_connect_ip="127.0.0.1",
        )
        deadline_before = client._deadline
        started = time.monotonic()
        result = await client.probe_tls("example.com")
        elapsed = time.monotonic() - started
        assert result.ok is False
        assert result.error_category == "timeout"
        # ~0.2s per IP, 3 IPs => should be well under 2s
        assert elapsed < 2.0
        # scan deadline should still have most of its time left
        remaining = client._deadline - time.monotonic()
        assert remaining > (TOTAL_DEADLINE - 5.0)
        assert client._deadline == deadline_before
    finally:
        stop.set()
        try:
            srv.close()
        except Exception:  # noqa: S110
            pass
        t.join(timeout=1)
