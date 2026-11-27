# Testing

| Layer | Tool | Covers |
|---|---|---|
| Unit | pytest, Vitest | Checks, redaction, validation, components |
| Integration | pytest with a temporary SQLite file | Endpoints, permissions, worker |
| End to end | Playwright | Register → verify → scan → report |
| Static | Ruff, mypy, ESLint, tsc | Code quality |
| Audit | `pip-audit`, `npm audit` | Dependencies |

Tests never contact third-party sites. Use a fake resolver and recorded responses.

## Required security tests
**SSRF:** private IPv4 and IPv6; loopback; `169.254.169.254`; IPv4-mapped IPv6; mixed public and private answers; decimal or hex IP text; redirect to internal; redirect to another host; DNS change after check; oversized and compressed-bomb responses; timeouts.

**Auth:** user A cannot read, change or delete user B's records on every endpoint; missing CSRF token; wrong `Origin`; wrong `Host`; expired and revoked sessions; reset token reuse; rate limits; closed registration.

**Content:** hostile header and cookie names render as text in web and PDF; cookie values never stored; AI evidence containing instructions changes nothing.

**Reliability:** two simultaneous scan requests create one scan; worker killed mid-scan ends as `failed`; cancel works; resolved finding reopens; skipped check does not resolve a finding.

## Every check needs
A passing case, a failing case and a malformed-input case.
