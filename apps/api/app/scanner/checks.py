from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

import httpx2

from app.scanner.client import (
    SafeResponse,
    TlsProbeResult,
    parse_set_cookie_headers,
)


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    outcome: str  # passed | failed | skipped | error
    title: str
    category: str  # tls | headers | cookies | disclosure
    severity: str
    confidence: str
    endpoint: str
    subject: str
    evidence: str


# --- Evidence sanitization ---


def sanitize_evidence(text: str | None, *, max_chars: int = 500) -> str:
    """Plain text, max 500 chars. No control chars, no markup, no query strings."""
    if not text:
        return ""
    # Remove query strings that might appear in text
    text = re.sub(r"\?[^\s]*", "?[redacted]", text)
    cleaned: list[str] = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}:
            cleaned.append(" ")
            continue
        # no markup
        if ch in {"<", ">", "&", '"', "'", "`"}:
            cleaned.append(" ")
            continue
        cleaned.append(ch)
    out = "".join(cleaned)
    out = re.sub(r"\s+", " ", out).strip()
    if len(out) > max_chars:
        out = out[:max_chars]
    return out


def _header(headers: httpx2.Headers, name: str) -> str | None:
    val = headers.get(name)
    return val if isinstance(val, str) else None


def _has_version_number(value: str) -> bool:
    # A version number disclosure: digits separated by dots, e.g. 1.2, 2.4.41
    return bool(re.search(r"\b\d+\.\d+(?:\.\d+)?\b", value))


# --- TLS checks ---


def check_tls_001(probe: TlsProbeResult, *, endpoint: str) -> CheckResult:
    cert_problem = {"expired", "hostname_mismatch", "untrusted", "self_signed"}
    if probe.ok:
        outcome = "passed"
        evidence = (
            f"Certificate OK; not_after={probe.not_after or 'unknown'}; "
            f"issuer={probe.issuer or 'unknown'}"
        )
        severity = "info"
    elif probe.error_category in cert_problem:
        outcome = "failed"
        evidence = f"Certificate problem: {probe.error_category}"
        severity = "high"
    elif probe.error_category in {"timeout", "unreachable"}:
        outcome = "error"
        evidence = f"TLS probe {probe.error_category}"
        severity = "medium"
    else:
        outcome = "error"
        evidence = f"TLS probe error: {probe.error_category or 'unknown'}"
        severity = "medium"
    return CheckResult(
        check_id="TLS-001",
        outcome=outcome,
        title="TLS certificate is valid",
        category="tls",
        severity=severity,
        confidence="high",
        endpoint=endpoint,
        subject="tls",
        evidence=sanitize_evidence(evidence),
    )


def check_tls_003(
    response: SafeResponse | None, *, endpoint: str, error: str | None = None
) -> CheckResult:
    """HTTP -> HTTPS redirect check. Uses no-follow response."""
    if error is not None:
        # connection refused / timeout -> skipped per rules
        outcome = "skipped"
        evidence = f"HTTP request not completed: {error}"
        return CheckResult(
            "TLS-003",
            outcome,
            "HTTP redirects to HTTPS",
            "tls",
            "medium",
            "high",
            endpoint,
            "http",
            sanitize_evidence(evidence),
        )
    assert response is not None
    status = response.status_code
    loc = response.redirect_url or ""
    if 300 <= status < 400 and loc.lower().startswith("https://"):
        return CheckResult(
            "TLS-003",
            "passed",
            "HTTP redirects to HTTPS",
            "tls",
            "info",
            "high",
            endpoint,
            "http",
            sanitize_evidence(f"{status} redirect to {loc}"),
        )
    if 300 <= status < 400:
        return CheckResult(
            "TLS-003",
            "failed",
            "HTTP redirects to HTTPS",
            "tls",
            "medium",
            "high",
            endpoint,
            "http",
            sanitize_evidence(f"{status} redirect to {loc or 'unknown'}"),
        )
    if 200 <= status < 400:
        # HTTP serves content
        return CheckResult(
            "TLS-003",
            "failed",
            "HTTP redirects to HTTPS",
            "tls",
            "medium",
            "high",
            endpoint,
            "http",
            sanitize_evidence(f"HTTP served content with status {status}"),
        )
    # unexpected status
    return CheckResult(
        "TLS-003",
        "error",
        "HTTP redirects to HTTPS",
        "tls",
        "medium",
        "medium",
        endpoint,
        "http",
        sanitize_evidence(f"Unexpected status {status}"),
    )


# --- Header checks (reuse HTTPS page response) ---


def check_hdr_001(response: SafeResponse, *, endpoint: str) -> CheckResult:
    hsts = _header(response.headers, "strict-transport-security")
    if not hsts:
        return CheckResult(
            "HDR-001",
            "failed",
            "HSTS header present",
            "headers",
            "medium",
            "high",
            endpoint,
            "strict-transport-security",
            "Missing Strict-Transport-Security header",
        )
    # max-age=0 fails
    m = re.search(r"max-age\s*=\s*(\d+)", hsts, flags=re.IGNORECASE)
    if not m:
        return CheckResult(
            "HDR-001",
            "failed",
            "HSTS header present",
            "headers",
            "medium",
            "high",
            endpoint,
            "strict-transport-security",
            sanitize_evidence(f"Invalid HSTS header: {hsts}"),
        )
    if int(m.group(1)) <= 0:
        return CheckResult(
            "HDR-001",
            "failed",
            "HSTS header present",
            "headers",
            "medium",
            "high",
            endpoint,
            "strict-transport-security",
            sanitize_evidence(f"HSTS max-age is 0: {hsts}"),
        )
    return CheckResult(
        "HDR-001",
        "passed",
        "HSTS header present",
        "headers",
        "info",
        "high",
        endpoint,
        "strict-transport-security",
        sanitize_evidence(f"HSTS: {hsts}"),
    )


def check_hdr_002(response: SafeResponse, *, endpoint: str) -> CheckResult:
    csp = _header(response.headers, "content-security-policy")
    report_only = _header(response.headers, "content-security-policy-report-only")
    # Report-Only does not count
    if csp and csp.strip():
        return CheckResult(
            "HDR-002",
            "passed",
            "Content-Security-Policy present",
            "headers",
            "info",
            "high",
            endpoint,
            "content-security-policy",
            sanitize_evidence(f"CSP present: {csp[:200]}"),
        )
    if report_only and report_only.strip():
        return CheckResult(
            "HDR-002",
            "failed",
            "Content-Security-Policy present",
            "headers",
            "medium",
            "high",
            endpoint,
            "content-security-policy",
            "CSP Report-Only present but does not count as enforcement",
        )
    return CheckResult(
        "HDR-002",
        "failed",
        "Content-Security-Policy present",
        "headers",
        "medium",
        "high",
        endpoint,
        "content-security-policy",
        "Missing Content-Security-Policy header",
    )


def check_hdr_003(response: SafeResponse, *, endpoint: str) -> CheckResult:
    xfo = _header(response.headers, "x-frame-options")
    if not xfo:
        return CheckResult(
            "HDR-003",
            "failed",
            "X-Frame-Options set",
            "headers",
            "medium",
            "high",
            endpoint,
            "x-frame-options",
            "Missing X-Frame-Options header",
        )
    val = xfo.strip().upper()
    if val in {"DENY", "SAMEORIGIN"}:
        return CheckResult(
            "HDR-003",
            "passed",
            "X-Frame-Options set",
            "headers",
            "info",
            "high",
            endpoint,
            "x-frame-options",
            sanitize_evidence(f"X-Frame-Options: {xfo}"),
        )
    return CheckResult(
        "HDR-003",
        "failed",
        "X-Frame-Options set",
        "headers",
        "medium",
        "high",
        endpoint,
        "x-frame-options",
        sanitize_evidence(f"X-Frame-Options must be DENY or SAMEORIGIN, got: {xfo}"),
    )


def check_hdr_004(response: SafeResponse, *, endpoint: str) -> CheckResult:
    xcto = _header(response.headers, "x-content-type-options")
    if xcto and xcto.strip().lower() == "nosniff":
        return CheckResult(
            "HDR-004",
            "passed",
            "X-Content-Type-Options nosniff",
            "headers",
            "info",
            "high",
            endpoint,
            "x-content-type-options",
            sanitize_evidence(f"X-Content-Type-Options: {xcto}"),
        )
    if not xcto:
        return CheckResult(
            "HDR-004",
            "failed",
            "X-Content-Type-Options nosniff",
            "headers",
            "low",
            "high",
            endpoint,
            "x-content-type-options",
            "Missing X-Content-Type-Options header",
        )
    return CheckResult(
        "HDR-004",
        "failed",
        "X-Content-Type-Options nosniff",
        "headers",
        "low",
        "high",
        endpoint,
        "x-content-type-options",
        sanitize_evidence(f"Unexpected X-Content-Type-Options: {xcto}"),
    )


def check_hdr_005(response: SafeResponse, *, endpoint: str) -> CheckResult:
    rp = _header(response.headers, "referrer-policy")
    if rp and rp.strip():
        return CheckResult(
            "HDR-005",
            "passed",
            "Referrer-Policy present",
            "headers",
            "info",
            "high",
            endpoint,
            "referrer-policy",
            sanitize_evidence(f"Referrer-Policy: {rp}"),
        )
    return CheckResult(
        "HDR-005",
        "failed",
        "Referrer-Policy present",
        "headers",
        "low",
        "high",
        endpoint,
        "referrer-policy",
        "Missing Referrer-Policy header",
    )


def check_hdr_006(response: SafeResponse, *, endpoint: str) -> CheckResult:
    pp = _header(response.headers, "permissions-policy")
    if pp and pp.strip():
        return CheckResult(
            "HDR-006",
            "passed",
            "Permissions-Policy present",
            "headers",
            "info",
            "high",
            endpoint,
            "permissions-policy",
            sanitize_evidence(f"Permissions-Policy: {pp[:200]}"),
        )
    return CheckResult(
        "HDR-006",
        "failed",
        "Permissions-Policy present",
        "headers",
        "low",
        "high",
        endpoint,
        "permissions-policy",
        "Missing Permissions-Policy header",
    )


# --- Cookie check ---


def check_cke_001(response: SafeResponse, *, endpoint: str) -> CheckResult:
    cookies = parse_set_cookie_headers(response.headers)
    if not cookies:
        return CheckResult(
            "CKE-001",
            "passed",
            "Cookie security flags",
            "cookies",
            "info",
            "high",
            endpoint,
            "cookies",
            "No cookies set",
        )
    issues: list[str] = []
    for c in cookies:
        missing: list[str] = []
        if not c.secure:
            missing.append("Secure")
        if not c.httponly:
            missing.append("HttpOnly")
        if not c.samesite:
            missing.append("SameSite")
        if missing:
            issues.append(f"{c.name}: missing {', '.join(missing)}")
    if issues:
        evidence = "; ".join(issues)
        return CheckResult(
            "CKE-001",
            "failed",
            "Cookie security flags",
            "cookies",
            "medium",
            "high",
            endpoint,
            "cookies",
            sanitize_evidence(evidence),
        )
    names = ", ".join(c.name for c in cookies)
    return CheckResult(
        "CKE-001",
        "passed",
        "Cookie security flags",
        "cookies",
        "info",
        "high",
        endpoint,
        "cookies",
        sanitize_evidence(f"Cookies with flags: {names}"),
    )


# --- Disclosure checks ---


def check_inf_001(response: SafeResponse, *, endpoint: str) -> CheckResult:
    """Fails only when version number disclosed in Server/X-Powered-By."""
    server = _header(response.headers, "server")
    xpb = _header(response.headers, "x-powered-by")
    disclosures: list[str] = []
    if server and _has_version_number(server):
        disclosures.append(f"Server: {server}")
    if xpb and _has_version_number(xpb):
        disclosures.append(f"X-Powered-By: {xpb}")
    if disclosures:
        return CheckResult(
            "INF-001",
            "failed",
            "Server version disclosure",
            "disclosure",
            "low",
            "high",
            endpoint,
            "server-version",
            sanitize_evidence("; ".join(disclosures)),
        )
    # present but no version number = pass
    evidence = "No version number disclosed"
    if server or xpb:
        parts = []
        if server:
            parts.append("Server present")
        if xpb:
            parts.append("X-Powered-By present")
        evidence = "; ".join(parts) + " (no version number)"
    return CheckResult(
        "INF-001",
        "passed",
        "Server version disclosure",
        "disclosure",
        "info",
        "high",
        endpoint,
        "server-version",
        sanitize_evidence(evidence),
    )


def check_inf_002(
    response: SafeResponse | None, *, endpoint: str, error: str | None = None
) -> CheckResult:
    """Passes only for 200 with Contact: line."""
    if error is not None:
        return CheckResult(
            "INF-002",
            "error",
            "security.txt present",
            "disclosure",
            "low",
            "medium",
            endpoint,
            "/.well-known/security.txt",
            sanitize_evidence(f"Request failed: {error}"),
        )
    assert response is not None
    if response.status_code != 200:
        return CheckResult(
            "INF-002",
            "failed",
            "security.txt present",
            "disclosure",
            "low",
            "high",
            endpoint,
            "/.well-known/security.txt",
            sanitize_evidence(f"status={response.status_code}"),
        )
    text = response.text or ""
    has_contact = any(
        line.strip().lower().startswith("contact:") and line.strip().split(":", 1)[1].strip()
        for line in text.splitlines()
    )
    if has_contact:
        return CheckResult(
            "INF-002",
            "passed",
            "security.txt present",
            "disclosure",
            "info",
            "high",
            endpoint,
            "/.well-known/security.txt",
            "security.txt has Contact line",
        )
    return CheckResult(
        "INF-002",
        "failed",
        "security.txt present",
        "disclosure",
        "low",
        "high",
        endpoint,
        "/.well-known/security.txt",
        "200 response missing Contact line",
    )


def check_inf_003(response: SafeResponse, *, endpoint: str) -> CheckResult:
    """X-Powered-By header disclosure."""
    xpb = _header(response.headers, "x-powered-by")
    if xpb and xpb.strip():
        return CheckResult(
            "INF-003",
            "failed",
            "X-Powered-By header disclosed",
            "disclosure",
            "low",
            "high",
            endpoint,
            "x-powered-by",
            sanitize_evidence(f"X-Powered-By: {xpb}"),
        )
    return CheckResult(
        "INF-003",
        "passed",
        "X-Powered-By header disclosed",
        "disclosure",
        "info",
        "high",
        endpoint,
        "x-powered-by",
        "No X-Powered-By header",
    )


def check_inf_004(response: SafeResponse, *, endpoint: str) -> CheckResult:
    """Server header disclosure (software name)."""
    server = _header(response.headers, "server")
    if not server or not server.strip():
        return CheckResult(
            "INF-004",
            "passed",
            "Server header disclosed",
            "disclosure",
            "info",
            "high",
            endpoint,
            "server",
            "No Server header",
        )
    # Any non-empty server header is a minor disclosure (version case also covered by INF-001).
    return CheckResult(
        "INF-004",
        "failed",
        "Server header disclosed",
        "disclosure",
        "low",
        "high",
        endpoint,
        "server",
        sanitize_evidence(f"Server: {server}"),
    )


# Registry for engine
HTTPS_PAGE_CHECKS = [
    check_hdr_001,
    check_hdr_002,
    check_hdr_003,
    check_hdr_004,
    check_hdr_005,
    check_hdr_006,
    check_cke_001,
    check_inf_001,
    check_inf_003,
    check_inf_004,
]
ALL_CHECK_IDS = [
    "TLS-001",
    "TLS-003",
    "HDR-001",
    "HDR-002",
    "HDR-003",
    "HDR-004",
    "HDR-005",
    "HDR-006",
    "CKE-001",
    "INF-001",
    "INF-002",
    "INF-003",
    "INF-004",
]
