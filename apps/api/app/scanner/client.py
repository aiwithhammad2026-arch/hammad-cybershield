from __future__ import annotations

import asyncio
import ipaddress
import re
import ssl
import time
import unicodedata
from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable
from dataclasses import dataclass
from types import TracebackType
from typing import Protocol
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx2
import idna

USER_AGENT = "HammadCyberShield/1.0"
ALLOWED_PORTS = {80, 443}
MAX_REDIRECTS = 3
MAX_REQUESTS_PER_CLIENT = 10
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_CONCURRENT_REQUESTS = 2
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 10.0
TOTAL_DEADLINE = 60.0
DNS_TIMEOUT = 5.0

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.ASCII)


class SafeClientError(ValueError):
    """Base error for safe client rejections."""


class SafeTargetError(SafeClientError):
    """Target/URL is not allowed."""


class SafeRequestError(SafeClientError):
    """Request failed or exceeded a safety limit."""


class Resolver(Protocol):
    async def resolve_ips(self, hostname: str) -> list[str]:
        """Resolve hostname to IP string addresses (A/AAAA)."""

    async def resolve_txt(self, hostname: str) -> list[str]:
        """Resolve TXT records as decoded strings."""


@dataclass(frozen=True)
class SafeResponse:
    status_code: int
    headers: httpx2.Headers
    url: str
    text: str
    content: bytes


class DefaultResolver:
    def __init__(self, *, timeout: float = DNS_TIMEOUT) -> None:
        self._timeout = timeout

    async def resolve_ips(self, hostname: str) -> list[str]:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = self._timeout
        resolver.timeout = self._timeout
        ips: list[str] = []
        for rdtype in ("A", "AAAA"):
            try:
                answer = await resolver.resolve(hostname, rdtype, raise_on_no_answer=False)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
                continue
            except dns.exception.DNSException as exc:
                raise SafeTargetError("DNS resolution failed.") from exc
            if answer.rrset is None:
                continue
            for item in answer:
                ips.append(item.address)
        if not ips:
            raise SafeTargetError("DNS resolution returned no addresses.")
        # Deterministic order, dedupe.
        seen: set[str] = set()
        out: list[str] = []
        for ip in ips:
            if ip not in seen:
                seen.add(ip)
                out.append(ip)
        return out

    async def resolve_txt(self, hostname: str) -> list[str]:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = self._timeout
        resolver.timeout = self._timeout
        try:
            answer = await resolver.resolve(hostname, "TXT", raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []
        except dns.exception.DNSException as exc:
            raise SafeTargetError("DNS TXT resolution failed.") from exc
        if answer.rrset is None:
            return []
        values: list[str] = []
        for rdata in answer:
            # dnspython returns TXT strings as bytes chunks.
            txt = getattr(rdata, "strings", None)
            if txt:
                try:
                    values.append(b"".join(txt).decode("utf-8", errors="strict"))
                except UnicodeDecodeError:
                    continue
            else:
                values.append(rdata.to_text().strip('"'))
        return values


def _is_forbidden_ipv4(addr: ipaddress.IPv4Address) -> bool:
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    # 100.64.0.0/10 carrier-grade NAT (not globally routable for our purpose).
    if addr in ipaddress.ip_network("100.64.0.0/10"):
        return True
    # 192.88.99.0/24 6to4 relay anycast; 192.88.99.1 explicitly called out.
    if addr in ipaddress.ip_network("192.88.99.0/24"):
        return True
    # 198.18.0.0/15 benchmarking.
    if addr in ipaddress.ip_network("198.18.0.0/15"):
        return True
    # 224.0.0.0/4 multicast already covered; keep explicit.
    if addr in ipaddress.ip_network("224.0.0.0/4"):
        return True
    # Limited broadcast.
    if addr == ipaddress.ip_address("255.255.255.255"):
        return True
    # Defense in depth: do not rely on is_global alone.
    return not addr.is_global


def _is_forbidden_ipv6(addr: ipaddress.IPv6Address) -> bool:
    # IPv4-mapped IPv6 addresses.
    if addr.ipv4_mapped is not None:
        return _is_forbidden_ipv4(addr.ipv4_mapped)

    # Allow IPv6 only inside 2000::/3; keep existing special-range rejections inside it.
    if addr not in ipaddress.ip_network("2000::/3"):
        return True

    # NAT64 well-known prefix 64:ff9b::/96 (and explicit examples).
    if addr in ipaddress.ip_network("64:ff9b::/96"):
        return True
    # NAT64 local-use prefix 64:ff9b:1::/48.
    if addr in ipaddress.ip_network("64:ff9b:1::/48"):
        return True
    # 6to4 2002::/16.
    if addr in ipaddress.ip_network("2002::/16"):
        return True
    # Teredo 2001::/32.
    if addr in ipaddress.ip_network("2001::/32"):
        return True
    # ORCHIDv2 2001:20::/28, documentation 2001:db8::/32.
    if addr in ipaddress.ip_network("2001:20::/28"):
        return True
    if addr in ipaddress.ip_network("2001:db8::/32"):
        return True

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True

    # Explicit bad cases mentioned by security review.
    if addr == ipaddress.ip_address("::127.0.0.1"):
        return True

    # Defense in depth: do not rely on is_global alone.
    return not addr.is_global


def is_forbidden_ip(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    addr = ipaddress.ip_address(value) if isinstance(value, str) else value
    if isinstance(addr, ipaddress.IPv4Address):
        return _is_forbidden_ipv4(addr)
    return _is_forbidden_ipv6(addr)


def _looks_like_ip_literal(host: str) -> bool:
    # Reject obvious IPv4/IPv6 literals, including bracketed IPv6.
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        pass
    # Decimal/hex/octal integer IP forms.
    if re.fullmatch(r"0x[0-9a-fA-F]+|[0-9]+", candidate):
        return True
    # Dotted forms with hex/octal/decimal parts that ipaddress may reject in odd forms.
    if re.fullmatch(r"[0-9a-fA-FxX.]+", candidate) and "." in candidate:
        parts = candidate.split(".")
        if 1 <= len(parts) <= 4 and all(parts):
            return True
    return False


def _normalize_hostname_input(hostname: str) -> str:
    # Normalize first: NFKC, map dot-like separators, lower, trim trailing dot/space.
    value = unicodedata.normalize("NFKC", hostname)
    value = value.replace("\u3002", ".").replace("\uff0e", ".").replace("\uff61", ".")
    value = value.strip().lower().rstrip(".")
    return value


def _is_all_numeric_label(label: str) -> bool:
    return bool(label) and label.isascii() and label.isdigit()


def normalize_hostname(hostname: str) -> str:
    raw = _normalize_hostname_input(hostname)
    if not raw:
        raise SafeTargetError("Hostname is required.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise SafeTargetError("Invalid hostname.")

    # Checks on normalized input before IDNA.
    if raw == "localhost" or raw.endswith(".localhost"):
        raise SafeTargetError("Localhost targets are not allowed.")
    if _looks_like_ip_literal(raw):
        raise SafeTargetError("IP address targets are not allowed.")

    try:
        # IDNA 2008 / UTS46 via idna package (not stdlib "idna" codec).
        ascii_host = idna.encode(raw, uts46=True).decode("ascii").lower().rstrip(".")
    except Exception as exc:
        raise SafeTargetError("Invalid hostname.") from exc

    if not ascii_host or len(ascii_host) > 253:
        raise SafeTargetError("Invalid hostname.")
    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise SafeTargetError("Hostname must be a fully qualified domain.")
    for label in labels:
        if not label or len(label) > 63 or not _HOSTNAME_LABEL_RE.fullmatch(label):
            raise SafeTargetError("Invalid hostname.")
    # Final ASCII name checks.
    if ascii_host == "localhost" or ascii_host.endswith(".localhost"):
        raise SafeTargetError("Localhost targets are not allowed.")
    if _looks_like_ip_literal(ascii_host):
        raise SafeTargetError("IP address targets are not allowed.")
    if _is_all_numeric_label(labels[-1]):
        raise SafeTargetError("Invalid hostname.")
    return ascii_host


def validate_target_url(
    url: str, *, allowed_ports: set[int] = ALLOWED_PORTS
) -> tuple[str, str, int, str]:
    raw = url.strip()
    if not raw:
        raise SafeTargetError("URL is required.")
    if any(ch in raw for ch in ["\r", "\n", "\t", " "]):
        raise SafeTargetError("Invalid URL.")
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SafeTargetError("Only http/https URLs are allowed.")
    if parts.username or parts.password:
        raise SafeTargetError("Credentials in URL are not allowed.")
    if not parts.hostname:
        raise SafeTargetError("Hostname is required.")
    if parts.path and not parts.path.startswith("/"):
        raise SafeTargetError("Invalid URL path.")
    host = normalize_hostname(parts.hostname)
    port = parts.port or (443 if scheme == "https" else 80)
    if port not in allowed_ports:
        raise SafeTargetError("Only ports 80 and 443 are allowed.")
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    port_part = "" if default_port else f":{port}"
    normalized = f"{scheme}://{host}{port_part}{path}{query}"
    return host, scheme, port, normalized


class _PinnedNetworkBackend:
    def __init__(self, backend: object, pinned_ip: str) -> None:
        self._backend = backend
        self._pinned_ip = pinned_ip

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[tuple[int, int, int | bytes]] | None = None,
    ) -> object:
        # Connect to the checked/pinned IP; SNI/Host remain the original hostname.
        return await self._backend.connect_tcp(  # type: ignore[attr-defined]
            self._pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[tuple[int, int, int | bytes]] | None = None,
    ) -> object:
        raise SafeTargetError("Unix sockets are not allowed.")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)  # type: ignore[attr-defined]


class _HTTPCoreAsyncByteStream(httpx2.AsyncByteStream):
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


class PinnedAsyncHTTPTransport(httpx2.AsyncBaseTransport):
    def __init__(self, *, pinned_ip: str) -> None:
        import httpcore2

        backend = httpcore2.AnyIOBackend()
        pinned_backend = _PinnedNetworkBackend(backend, pinned_ip)
        self._pool = httpcore2.AsyncConnectionPool(
            ssl_context=ssl.create_default_context(),
            max_connections=MAX_CONCURRENT_REQUESTS,
            max_keepalive_connections=0,
            keepalive_expiry=1.0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=pinned_backend,  # type: ignore[arg-type]
        )

    async def __aenter__(self) -> PinnedAsyncHTTPTransport:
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
            stream=_HTTPCoreAsyncByteStream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


TransportFactory = Callable[..., httpx2.AsyncBaseTransport]


class SafeClient:
    def __init__(
        self,
        *,
        resolver: Resolver | None = None,
        transport_factory: TransportFactory | None = None,
    ) -> None:
        # Injection is only possible through constructor args (tests). No env/settings/API reads.
        self._resolver = resolver or DefaultResolver()
        self._transport_factory = transport_factory
        self._request_count = 0
        self._semaphore = asyncio.Semaphore(MAX_CONCURRENT_REQUESTS)
        self._deadline = time.monotonic() + TOTAL_DEADLINE

    async def resolve_and_validate_ips(self, hostname: str) -> list[str]:
        ips = await self._resolver.resolve_ips(hostname)
        if not ips:
            raise SafeTargetError("DNS resolution returned no addresses.")
        for ip in ips:
            try:
                parsed = ipaddress.ip_address(ip)
            except ValueError as exc:
                raise SafeTargetError("DNS resolution returned invalid address.") from exc
            if is_forbidden_ip(parsed):
                raise SafeTargetError("Target resolves to a forbidden IP address.")
        return ips

    async def lookup_verify_txt(self, domain: str) -> list[str]:
        host = normalize_hostname(domain)
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise SafeRequestError("Total deadline exceeded.")
        try:
            async with asyncio.timeout(remaining):
                # DNS TXT lookup goes through the resolver interface; no A/AAAA requirement.
                return await self._resolver.resolve_txt(host)
        except TimeoutError as exc:
            raise SafeRequestError("Total deadline exceeded.") from exc

    async def fetch_url(self, url: str) -> SafeResponse:
        if self._request_count >= MAX_REQUESTS_PER_CLIENT:
            raise SafeRequestError("Safe client request limit exceeded.")
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise SafeRequestError("Total deadline exceeded.")
        try:
            async with asyncio.timeout(remaining):
                return await self._fetch_with_redirects(
                    url,
                    deadline=self._deadline,
                    redirects=0,
                    original_host=None,
                    original_scheme=None,
                )
        except TimeoutError as exc:
            raise SafeRequestError("Total deadline exceeded.") from exc

    async def _fetch_with_redirects(
        self,
        url: str,
        *,
        deadline: float,
        redirects: int,
        original_host: str | None,
        original_scheme: str | None,
    ) -> SafeResponse:
        host, scheme, port, normalized = validate_target_url(url)
        if original_host is not None and host != original_host:
            raise SafeTargetError("Redirect to a different hostname is not allowed.")
        if original_scheme == "https" and scheme == "http":
            raise SafeTargetError("Redirect from https to http is not allowed.")
        if original_host is None:
            original_host = host
            original_scheme = scheme

        ips = await self.resolve_and_validate_ips(host)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SafeRequestError("Total deadline exceeded.")
        # Try validated IPs in resolved order until one succeeds.
        last_exc: Exception | None = None
        for ip in ips:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SafeRequestError("Total deadline exceeded.")
            try:
                response = await self._fetch_once(
                    normalized_url=normalized,
                    host=host,
                    scheme=scheme,
                    port=port,
                    pinned_ip=ip,
                    deadline=deadline,
                )
            except SafeClientError:
                raise
            except Exception as exc:  # pragma: no cover - mapped below
                last_exc = exc
                continue
            if 300 <= response.status_code < 400:
                location = response.headers.get("location")
                if not location:
                    raise SafeTargetError("Redirect without Location header is not allowed.")
                if redirects >= MAX_REDIRECTS:
                    raise SafeTargetError("Too many redirects.")
                next_url = _resolve_redirect(normalized, location)
                next_host, next_scheme, _, next_normalized = validate_target_url(next_url)
                if next_host != original_host:
                    raise SafeTargetError("Redirect to a different hostname is not allowed.")
                if original_scheme == "https" and next_scheme == "http":
                    raise SafeTargetError("Redirect from https to http is not allowed.")
                return await self._fetch_with_redirects(
                    next_normalized,
                    deadline=deadline,
                    redirects=redirects + 1,
                    original_host=original_host,
                    original_scheme=original_scheme,
                )
            return response
        if last_exc is not None:
            raise SafeRequestError("Target request failed.") from last_exc
        raise SafeRequestError("Target request failed.")

    async def _fetch_once(
        self,
        *,
        normalized_url: str,
        host: str,
        scheme: str,
        port: int,
        pinned_ip: str,
        deadline: float,
    ) -> SafeResponse:
        if self._request_count >= MAX_REQUESTS_PER_CLIENT:
            raise SafeRequestError("Safe client request limit exceeded.")
        self._request_count += 1

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SafeRequestError("Total deadline exceeded.")

        connect_timeout = min(CONNECT_TIMEOUT, remaining)
        read_timeout = min(READ_TIMEOUT, remaining)
        write_timeout = min(READ_TIMEOUT, remaining)
        pool_timeout = min(CONNECT_TIMEOUT, remaining)

        timeout = httpx2.Timeout(
            connect=connect_timeout,
            read=read_timeout,
            write=write_timeout,
            pool=pool_timeout,
        )
        limits = httpx2.Limits(max_connections=MAX_CONCURRENT_REQUESTS, max_keepalive_connections=0)

        async with self._semaphore:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SafeRequestError("Total deadline exceeded.")

            if self._transport_factory is not None:
                transport = self._transport_factory(
                    pinned_ip=pinned_ip, host=host, port=port, scheme=scheme
                )
            else:
                transport = _build_pinned_transport(pinned_ip=pinned_ip)

            async with httpx2.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                verify=True,
                trust_env=False,
                limits=limits,
                transport=transport,
                headers={"User-Agent": USER_AGENT},
            ) as client:
                try:
                    async with client.stream(
                        "GET", normalized_url, headers={"Host": host}
                    ) as resp:
                        content = await _read_limited_body(
                            resp, deadline=deadline, max_bytes=MAX_RESPONSE_BYTES
                        )
                        return SafeResponse(
                            status_code=resp.status_code,
                            headers=httpx2.Headers(resp.headers.raw),
                            url=str(resp.url),
                            text=_decode_text(content, resp.headers.get("content-type")),
                            content=content,
                        )
                except SafeClientError:
                    raise
                except (httpx2.TimeoutException, TimeoutError) as exc:
                    raise SafeRequestError("Target request timed out.") from exc
                except httpx2.HTTPError as exc:
                    raise SafeRequestError("Target request failed.") from exc
                except Exception as exc:
                    # httpcore2/httpx2 transport errors and other network failures.
                    name = exc.__class__.__name__
                    if "Timeout" in name:
                        raise SafeRequestError("Target request timed out.") from exc
                    raise SafeRequestError("Target request failed.") from exc


def _resolve_redirect(base_url: str, location: str) -> str:
    # urllib.parse.urljoin handles relative/absolute; we validate after.
    from urllib.parse import urljoin

    return urljoin(base_url, location)


def _decode_text(content: bytes, content_type: str | None) -> str:
    encoding = "utf-8"
    if content_type:
        match = re.search(r"charset=([^\s;]+)", content_type, flags=re.IGNORECASE)
        if match:
            encoding = match.group(1).strip("\"'") or "utf-8"
    try:
        return content.decode(encoding, errors="replace")
    except LookupError:
        return content.decode("utf-8", errors="replace")


async def _read_limited_body(
    response: httpx2.Response, *, deadline: float, max_bytes: int
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in response.aiter_bytes():
        if time.monotonic() > deadline:
            raise SafeRequestError("Total deadline exceeded.")
        total += len(chunk)
        if total > max_bytes:
            raise SafeRequestError("Response body too large.")
        chunks.append(chunk)
        # Slow-drip guard: total deadline checked on every chunk.
    if time.monotonic() > deadline:
        raise SafeRequestError("Total deadline exceeded.")
    return b"".join(chunks)


def _build_pinned_transport(*, pinned_ip: str) -> httpx2.AsyncBaseTransport:
    return PinnedAsyncHTTPTransport(pinned_ip=pinned_ip)
