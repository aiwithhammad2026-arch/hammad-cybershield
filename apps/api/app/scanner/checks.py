from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

import httpx2

from app.scanner.client import SafeResponse, TlsProbeResult, parse_set_cookie_headers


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
    elif probe.error_category in cert_problem:
        outcome = "failed"
        evidence = f"Certificate problem: {probe.error_category}"
    elif probe.error_category in {"timeout", "unreachable"}:
        outcome = "error"
        evidence = f"TLS probe {probe.error_category}"
    else:
        outcome = "error"
        evidence = f"TLS probe error: {probe.error_category or 'unknown'}"
    return CheckResult(
        check_id="TLS-001",
        outcome=outcome,
        title="Certificate invalid or expired",
        category="tls",
        severity="high",
        confidence="high",
        endpoint=endpoint,
        subject="tls",
        evidence=sanitize_evidence(evidence),
    )


def check_tls_002(probe: TlsProbeResult, *, endpoint: str) -> CheckResult:
    """Uses TLS-001 probe: days_left under 30 fails, skipped if no certificate info."""
    cert_problem = {"expired", "hostname_mismatch", "untrusted", "self_signed"}
    if probe.error_category in cert_problem or probe.error_category in {"timeout", "unreachable"}:
        # no reliable certificate info
        return CheckResult(
            check_id="TLS-002",
            outcome="skipped",
            title="Certificate expires within 30 days",
            category="tls",
            severity="medium",
            confidence="high",
            endpoint=endpoint,
            subject="tls",
            evidence=sanitize_evidence(f"No certificate info: {probe.error_category}"),
        )
    if probe.days_left is None:
        return CheckResult(
            check_id="TLS-002",
            outcome="skipped",
            title="Certificate expires within 30 days",
            category="tls",
            severity="medium",
            confidence="high",
            endpoint=endpoint,
            subject="tls",
            evidence="No certificate expiry info",
        )
    if probe.days_left < 30:
        return CheckResult(
            check_id="TLS-002",
            outcome="failed",
            title="Certificate expires within 30 days",
            category="tls",
            severity="medium",
            confidence="high",
            endpoint=endpoint,
            subject="tls",
            evidence=sanitize_evidence(
                f"days_left={probe.days_left}; not_after={probe.not_after or 'unknown'}"
            ),
        )
    return CheckResult(
        check_id="TLS-002",
        outcome="passed",
        title="Certificate expires within 30 days",
        category="tls",
        severity="medium",
        confidence="high",
        endpoint=endpoint,
        subject="tls",
        evidence=sanitize_evidence(
            f"days_left={probe.days_left}; not_after={probe.not_after or 'unknown'}"
        ),
    )


def check_tls_003(
    response: SafeResponse | None, *, endpoint: str, error: str | None = None
) -> CheckResult:
    """HTTP -> HTTPS redirect check. Uses no-follow response."""
    if error is not None:
        outcome = "skipped"
        evidence = f"HTTP request not completed: {error}"
        return CheckResult(
            "TLS-003",
            outcome,
            "HTTP does not redirect to HTTPS",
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
            "HTTP does not redirect to HTTPS",
            "tls",
            "medium",
            "high",
            endpoint,
            "http",
            sanitize_evidence(f"{status} redirect to {loc}"),
        )
    if 300 <= status < 400:
        return CheckResult(
            "TLS-003",
            "failed",
            "HTTP does not redirect to HTTPS",
            "tls",
            "medium",
            "high",
            endpoint,
            "http",
            sanitize_evidence(f"{status} redirect to {loc or 'unknown'}"),
        )
    if 200 <= status < 400:
        return CheckResult(
            "TLS-003",
            "failed",
            "HTTP does not redirect to HTTPS",
            "tls",
            "medium",
            "high",
            endpoint,
            "http",
            sanitize_evidence(f"HTTP served content with status {status}"),
        )
    return CheckResult(
        "TLS-003",
        "error",
        "HTTP does not redirect to HTTPS",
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
            "HSTS missing",
            "headers",
            "medium",
            "high",
            endpoint,
            "strict-transport-security",
            "Missing Strict-Transport-Security header",
        )
    m = re.search(r"max-age\s*=\s*(\d+)", hsts, flags=re.IGNORECASE)
    if not m:
        return CheckResult(
            "HDR-001",
            "failed",
            "HSTS missing",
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
            "HSTS missing",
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
        "HSTS missing",
        "headers",
        "medium",
        "high",
        endpoint,
        "strict-transport-security",
        sanitize_evidence(f"HSTS: {hsts}"),
    )


def check_hdr_002(response: SafeResponse, *, endpoint: str) -> CheckResult:
    csp = _header(response.headers, "content-security-policy")
    report_only = _header(response.headers, "content-security-policy-report-only")
    if csp and csp.strip():
        return CheckResult(
            "HDR-002",
            "passed",
            "Content-Security-Policy missing",
            "headers",
            "medium",
            "high",
            endpoint,
            "content-security-policy",
            sanitize_evidence(f"CSP present: {csp[:200]}"),
        )
    if report_only and report_only.strip():
        return CheckResult(
            "HDR-002",
            "failed",
            "Content-Security-Policy missing",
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
        "Content-Security-Policy missing",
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
            "No clickjacking protection",
            "headers",
            "low",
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
            "No clickjacking protection",
            "headers",
            "low",
            "high",
            endpoint,
            "x-frame-options",
            sanitize_evidence(f"X-Frame-Options: {xfo}"),
        )
    return CheckResult(
        "HDR-003",
        "failed",
        "No clickjacking protection",
        "headers",
        "low",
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
            "`X-Content-Type-Options` missing",
            "headers",
            "low",
            "high",
            endpoint,
            "x-content-type-options",
            sanitize_evidence(f"X-Content-Type-Options: {xcto}"),
        )
    if not xcto:
        return CheckResult(
            "HDR-004",
            "failed",
            "`X-Content-Type-Options` missing",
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
        "`X-Content-Type-Options` missing",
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
            "Referrer-Policy missing",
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
        "Referrer-Policy missing",
        "headers",
        "info",
        "high",
        endpoint,
        "referrer-policy",
        "Missing Referrer-Policy header",
    )


# --- Cookie checks ---


def check_cke_001(response: SafeResponse, *, endpoint: str) -> CheckResult:
    cookies = parse_set_cookie_headers(response.headers)
    if not cookies:
        return CheckResult(
            "CKE-001",
            "passed",
            "Cookie missing `Secure`",
            "cookies",
            "medium",
            "high",
            endpoint,
            "cookies",
            "No cookies set",
        )
    issues: list[str] = []
    for c in cookies:
        if not c.secure:
            issues.append(f"{c.name}: missing Secure")
    if issues:
        return CheckResult(
            "CKE-001",
            "failed",
            "Cookie missing `Secure`",
            "cookies",
            "medium",
            "high",
            endpoint,
            "cookies",
            sanitize_evidence("; ".join(issues)),
        )
    names = ", ".join(c.name for c in cookies)
    return CheckResult(
        "CKE-001",
        "passed",
        "Cookie missing `Secure`",
        "cookies",
        "medium",
        "high",
        endpoint,
        "cookies",
        sanitize_evidence(f"Cookies with Secure: {names}"),
    )


_SESSION_NAME_RE = re.compile(r"(session|sessid|sid|auth|token|jwt|login)", re.IGNORECASE)


def check_cke_002(response: SafeResponse, *, endpoint: str) -> CheckResult:
    cookies = parse_set_cookie_headers(response.headers)
    if not cookies:
        return CheckResult(
            "CKE-002",
            "passed",
            "Likely session cookie missing `HttpOnly`",
            "cookies",
            "medium",
            "high",
            endpoint,
            "cookies",
            "No cookies set",
        )
    likely = [c for c in cookies if _SESSION_NAME_RE.search(c.name)]
    if not likely:
        return CheckResult(
            "CKE-002",
            "passed",
            "Likely session cookie missing `HttpOnly`",
            "cookies",
            "medium",
            "high",
            endpoint,
            "cookies",
            "No likely session cookies",
        )
    issues: list[str] = []
    for c in likely:
        if not c.httponly:
            flags = []
            if c.secure:
                flags.append("Secure")
            if c.samesite:
                flags.append(f"SameSite={c.samesite}")
            flag_str = ", ".join(flags) if flags else "no flags"
            issues.append(f"{c.name}: missing HttpOnly ({flag_str})")
    if issues:
        return CheckResult(
            "CKE-002",
            "failed",
            "Likely session cookie missing `HttpOnly`",
            "cookies",
            "medium",
            "high",
            endpoint,
            "cookies",
            sanitize_evidence("; ".join(issues)),
        )
    return CheckResult(
        "CKE-002",
        "passed",
        "Likely session cookie missing `HttpOnly`",
        "cookies",
        "medium",
        "high",
        endpoint,
        "cookies",
        sanitize_evidence(
            "Likely session cookies have HttpOnly: " + ", ".join(c.name for c in likely)
        ),
    )


def check_cke_003(response: SafeResponse, *, endpoint: str) -> CheckResult:
    cookies = parse_set_cookie_headers(response.headers)
    if not cookies:
        return CheckResult(
            "CKE-003",
            "passed",
            "Cookie missing `SameSite`",
            "cookies",
            "low",
            "high",
            endpoint,
            "cookies",
            "No cookies set",
        )
    issues: list[str] = []
    for c in cookies:
        if not c.samesite:
            issues.append(f"{c.name}: missing SameSite")
    if issues:
        return CheckResult(
            "CKE-003",
            "failed",
            "Cookie missing `SameSite`",
            "cookies",
            "low",
            "high",
            endpoint,
            "cookies",
            sanitize_evidence("; ".join(issues)),
        )
    names = ", ".join(c.name for c in cookies)
    return CheckResult(
        "CKE-003",
        "passed",
        "Cookie missing `SameSite`",
        "cookies",
        "low",
        "high",
        endpoint,
        "cookies",
        sanitize_evidence(f"Cookies with SameSite: {names}"),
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
            "Server version disclosed",
            "disclosure",
            "info",
            "high",
            endpoint,
            "server-version",
            sanitize_evidence("; ".join(disclosures)),
        )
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
        "Server version disclosed",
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
            "`security.txt` not found",
            "disclosure",
            "info",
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
            "`security.txt` not found",
            "disclosure",
            "info",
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
            "`security.txt` not found",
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
        "`security.txt` not found",
        "disclosure",
        "info",
        "high",
        endpoint,
        "/.well-known/security.txt",
        "200 response missing Contact line",
    )


REMEDIATION_BY_CHECK_ID: dict[str, str] = {
    "TLS-001": (
        "Install a valid certificate from a trusted CA and ensure the full chain is served. "
        "Renew expired certificates immediately."
    ),
    "TLS-002": ("Renew the TLS certificate before it expires and automate renewal where possible."),
    "TLS-003": (
        "Configure HTTP (port 80) to redirect to HTTPS with a 301/308 redirect to the same "
        "host and path."
    ),
    "HDR-001": (
        "Add a Strict-Transport-Security header with a strong max-age "
        "(e.g. max-age=31536000; includeSubDomains) after confirming HTTPS works everywhere."
    ),
    "HDR-002": (
        "Add an enforcing Content-Security-Policy header tailored to your site. "
        "Start with a restrictive policy and relax only what is needed."
    ),
    "HDR-003": "Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors.",
    "HDR-004": "Add the header: X-Content-Type-Options: nosniff.",
    "HDR-005": (
        "Add a Referrer-Policy header (e.g. strict-origin-when-cross-origin or no-referrer) "
        "appropriate for your application."
    ),
    "CKE-001": "Set the Secure flag on cookies so they are only sent over HTTPS.",
    "CKE-002": (
        "Set the HttpOnly flag on session cookies to reduce exposure to client-side script access."
    ),
    "CKE-003": (
        "Set an explicit SameSite attribute (Lax, Strict, or None with Secure) on cookies."
    ),
    "INF-001": (
        "Configure the server/framework to remove or generalize Server and X-Powered-By "
        "version numbers."
    ),
    "INF-002": (
        "Publish a /.well-known/security.txt file with at least a Contact line per RFC 9116."
    ),
}


def remediation_for_check(check_id: str) -> str | None:
    return REMEDIATION_BY_CHECK_ID.get(check_id)


# Registry for engine
HTTPS_PAGE_CHECKS = [
    check_hdr_001,
    check_hdr_002,
    check_hdr_003,
    check_hdr_004,
    check_hdr_005,
    check_cke_001,
    check_cke_002,
    check_cke_003,
    check_inf_001,
]
ALL_CHECK_IDS = [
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
]
