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

### Phase 5-6 (implemented)
**SSRF/SafeClient:** private/loopback/link-local/reserved IPv4 and IPv6 blocked (including IPv4-mapped IPv6 and `169.254.169.254`); DNS answers validated; redirect targets revalidated (same host only, max 3); connect/read/scan/request/body limits enforced; DNS rebinding guarded by connecting to checked IP with Host/SNI; TLS probe uses cert verification and sends no HTTP data; fake resolver/transport used in tests (no third-party sites).

**Scanner/worker:** domain re-verified before checks; 13 passive checks (`TLS-001..003,HDR-001..005,CKE-001..003,INF-001..002`) with passing/failing/malformed cases; evidence sanitized (plain text, no cookie values, no auth/query strings, no control chars/markup, max 500 chars); queue claim limits 2 running scans; stale running scan marked failed; cancel queued/running scans; scan detail/check reasons in UI use fixed messages (never scanned text).

**Web/UI:** scanner/scans/scan-detail states covered by Vitest; Playwright e2e smoke remains green; demo mode never calls real API.

### Planned (later phases)
**Content:** hostile scanned content rendered as text in PDF; AI evidence containing instructions changes nothing.

**Reliability:** resolved finding reopens; skipped check does not resolve a finding.

## Every check needs
A passing case, a failing case and a malformed-input case.

## Stage 7 (Findings + Dashboard)
- Backend: findings list/detail ownership + filter validation + severity-rank sort, PATCH status lifecycle (allowed transitions, manual resolved forbidden, reason rules, control-char stripping), guarded update (409 on conflict), audit entry on real change only, scanner reopens only `resolved` (false_positive/accepted_risk kept; occurrence + last_seen_at still recorded), dashboard summary SQL aggregates (user-scoped, no whole-table loads) with query-count non-growth test (200 findings).
- Frontend: Vitest coverage for vulnerabilities list/detail states, filters, status dialog/confirm, 404/409/422 handling, hostile evidence/plain-text rendering, dashboard loading/error/empty/real-data rendering.
- E2E: Playwright includes overflow regression check (390px/1280px) with long unbroken evidence tokens on dashboard/vulnerabilities/vulnerability-detail/scan-detail.
