# Testing

| Layer | Tool | Covers |
|---|---|---|
| Unit | pytest, Vitest | Validation, security helpers, components |
| Integration | pytest with a temporary SQLite file | Endpoints, auth, ownership, worker |
| End to end | Playwright | Core flows (mock mode for UI e2e) |
| Static | Ruff, mypy, ESLint, tsc | Code quality |
| Audit | `pip-audit`, `npm audit` | Dependencies |

Tests never contact third-party sites. Use a fake resolver and recorded responses.

## Required security tests

### Phase 4 (implemented now)
**Auth/CSRF:** missing/invalid `Origin` rejected; missing/wrong `X-CSRF-Token` rejected for signed-in state-changing requests; signed-out state-changing requests require JSON content type; wrong `Host` rejected with standard error format; expired and revoked sessions are not accepted; reset token reuse rejected; reset token expiry rejected; first registration wins and registration closes; parallel registration/login race cases; login rate limit counts before password check and clears on success; common password rejected (12+ chars list); unknown email login still verifies dummy Argon2 hash.

**Ownership/privacy:** user A cannot see or delete user B session (404). `GET /me/sessions` and `DELETE /me/sessions/{id}` are ownership-scoped.

**Input/safety:** 64 KB request body limit counts actual bytes and returns 413 `REQUEST_TOO_LARGE`; validation errors do not echo submitted secrets; security headers and `X-Request-ID` present on success and error responses.

**Audit:** login success/failure, password change success/failure, password reset request/completion are audited; passwords/tokens are never logged.

**Password reset:** when `EMAIL_ENABLED=false`, `POST /auth/forgot-password` returns 503 `EMAIL_NOT_CONFIGURED` for every address; when enabled, returns 202 for every address. Local CLI creates a one-time hashed reset link (30 minutes, single use): `uv run python -m app.cli reset-link --email you@example.com`.

### Planned (later phases)
**SSRF:** private IPv4 and IPv6; loopback; `169.254.169.254`; IPv4-mapped IPv6; mixed public and private answers; decimal or hex IP text; redirect to internal; redirect to another host; DNS change after check; oversized and compressed-bomb responses; timeouts.

**Content:** hostile header and cookie names render as text in web and PDF; cookie values never stored; AI evidence containing instructions changes nothing.

**Reliability:** two simultaneous scan requests create one scan; worker killed mid-scan ends as `failed`; cancel works; resolved finding reopens; skipped check does not resolve a finding.

## Every check needs
A passing case, a failing case and a malformed-input case.