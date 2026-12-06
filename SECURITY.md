# Security

Mandatory. If another document conflicts with this one, this one wins. No application is immune to attack; these rules reduce known risks.

## Reporting a problem
Report privately to the repository owner (enable GitHub private vulnerability reporting). Do not open a public issue.

## Threats and controls
| Threat | Control |
|---|---|
| Scanning someone else's site | Domain verification and authorization record |
| Scanner reaching internal systems (SSRF) | Safe client below |
| Password guessing | Argon2id, rate limits |
| Session theft | HttpOnly cookie, expiry, revocation |
| CSRF | Token, `Origin` check, SameSite |
| Another site attacking the local app (DNS rebinding) | Strict `Host` allow-list, bind to `127.0.0.1` |
| Reading others' data | Owner filter on every query |
| XSS or PDF injection from scanned sites | Escape all scanned text |
| SQL injection | Parameterized queries only |
| Prompt injection | AI has no tools or authority |
| Vulnerable dependencies | Lockfiles, audits, updates |

## Accounts and sessions
- Password 12 to 128 characters; reject common passwords; no composition rules
- Argon2id with library defaults
- Random 256-bit session token; store only its hash; new token at login
- Cookie: `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` whenever served over HTTPS (required off localhost)
- Idle expiry 24 hours, absolute 7 days
- Registration closes after the first account unless `ALLOW_REGISTRATION=true`
- First-run registration must happen before exposing the app to any network
- Reset token: single use, 30 minutes, stored hashed

## Rate limits
| Action | Limit |
|---|---|
| Login failures | 5 per 15 minutes per email and IP |
| Password reset request | 3 per hour |
| Register | 5 per hour per IP |
| Domain verify | 10 per hour |
| Start scan | 10 per hour per user |
| Assistant | 20 per hour per user |

## Domain verification
DNS TXT record `cybershield-verify=<token>`, or the token in `/.well-known/cybershield.txt` over HTTPS. Covers that exact hostname only. Checked again before every scan. IP addresses and `localhost` are not accepted.

## Safe client (only way to reach a target)
1. Normalize the hostname (IDNA, lowercase); reject credentials, other schemes and ports other than 80 and 443.
2. Resolve all addresses. Reject the target if **any** is not globally routable, including IPv4-mapped IPv6, private, loopback, link-local, multicast and reserved ranges.
3. Connect to the checked IP while sending the real `Host` and TLS server name, so DNS cannot change between check and use.
4. Ignore proxy environment variables. Do not auto-follow redirects: repeat steps 1 to 3 for each, at most 3, same hostname only.
5. Limits: connect 5 s, read 10 s, scan 60 s, 10 requests, 1 MB per response (after decompression), 2 concurrent scans.
6. User-Agent: `HammadCyberShield/1.0`.
7. Certificate verification stays on. TLS-001 uses a separate handshake that records the problem and sends no HTTP data; the scan's other HTTPS checks are then `skipped`.

Tests inject a fake resolver. There is no setting that disables these protections.

## Web protections
- `Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`
- `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, HSTS when on HTTPS
- No `dangerouslySetInnerHTML`; no tokens in `localStorage`
- Request body limit 64 KB; API docs page disabled in production

## Data
- Never store or log cookie values, `Authorization` values or query strings from targets; keep names and flags only
- Escape text passed to ReportLab, which interprets markup
- Report file names are server-generated; never build paths from user input
- Secrets only in `.env`; app refuses to start with a placeholder `SECRET_KEY` in production
- Audit: login, password change, verification, scan start, finding status change, deletion
- Scan UI shows scanned evidence as plain text; check reasons and scan error messages are fixed application strings, never scanned response content

## Reports and notifications (Phase 8)
- Reports are **PDF only**, generated from a snapshot of scan data at creation time (no live rows).
- Report PDFs are stored server-side with server-generated UUID file names under the configured reports directory; never build paths from user input.
- Report download is owner-only and served as an attachment (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
- Report creation is rate limited to **10 reports per user per hour** (429 with `Retry-After`).
- Notifications are **in-app only** in Phase 8 (scan completed/failed, new critical/high findings). **Email notifications are deferred to Phase 9.**
- Notification payloads contain IDs/counts/status only; never URLs with query strings, cookie/auth values, evidence text, or project/domain free text.
- Notification creation is best-effort in its own transaction after scan finalization and must never change or fail the scan result.

## Account deletion (Phase 9)
- `DELETE /api/v1/me` requires an authenticated session, CSRF/origin checks, and the current password in the JSON body (`{"password": "..."}`).
- Auth is checked before body validation (signed-out/missing/invalid body returns 401, not 422).
- Failed deletion password attempts are rate limited (5 per 15 minutes per user; 429 with `Retry-After`); wrong password returns 401 and does not delete anything.
- If the user owns any queued/running scan, deletion is rejected with 409 `SCAN_IN_PROGRESS` (nothing deleted).
- Deletion runs in one DB transaction: active-scan check, audit PII scrub, anonymized deletion audit row, then user delete (FK cascades remove sessions, password resets, projects, scans, checks, findings, occurrences, reports, notifications).
- Audit retention/privacy on delete: user-owned audit rows keep action/timestamp but have `ip` cleared and `target` redacted when it contains the user's email/name; rows whose target equals the user's email (including user_id NULL rows such as failed logins) are also scrubbed. One anonymized `account_delete_success` audit row is kept (`user_id` NULL, no email/name/ip/token).
- Email-keyed rate-limit rows (e.g. `login:email:<email>`) are deleted; account/user-id deletion/change-password rate limits are cleared.
- Report PDF files (and leftover `.tmp` files) are removed best-effort after commit; orphan PDF cleanup at startup removes stray UUID-named PDFs not referenced in DB.
- On success the server returns 204 and clears the session cookie.

## AI
- Off by default
- Send only check ID, title, severity and redacted evidence; no hostnames or email unless the user allows it
- Evidence is data, never instructions; no tools, network actions or database writes
- Output shown as plain text; label it "AI explanation, verify before acting"

## Release gate
All security tests in `docs/TESTING.md` pass and dependency audits are reviewed.


## Finding lifecycle (Phase 7)
- Manual status changes: `open -> false_positive|accepted_risk`, `false_positive|accepted_risk -> open`, `false_positive <-> accepted_risk`, `resolved -> open`. Users cannot set `resolved` manually (scan-only).
- Reason required (3-500 chars, control chars stripped) for `false_positive`/`accepted_risk`.
- Status updates use guarded DB update (`id + current status`) and return 409 on conflict; no lost update.
- Every real status change writes an audit log entry (`finding.status_change`, target includes old/new status, user/ip). No-op same-status updates do not write audit entries.
- Scanner reopens only `resolved` findings when observed again; `false_positive`/`accepted_risk` remain unchanged but occurrence and `last_seen_at` are recorded.
