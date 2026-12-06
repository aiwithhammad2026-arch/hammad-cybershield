# API Documentation

Planned contract. Base path `/api/v1`. JSON over the same origin. FastAPI's OpenAPI output becomes the exact reference after Phase 2.

## Conventions
- **Auth:** session cookie `cs_session`
- **CSRF/Origin:** every state-changing request checks `Origin` against `APP_URL` and rejects a missing Origin. Signed-in `POST`, `PATCH`, `DELETE` requests also send `X-CSRF-Token`. Signed-out state-changing requests require a JSON content type (empty body allowed). Do not trust `X-Forwarded-*` headers.
- **Lists:** `?page=1&page_size=20&sort=-created_at&q=` â†’ `{ "items": [], "total": 0, "page": 1, "page_size": 20 }`; max size 100; sort fields are allow-listed
- **Ownership:** another user's record returns `404`
- Unknown request fields are rejected
- **Body limit:** JSON/request bodies are limited to 64 KB of actual bytes; oversized bodies return 413 `REQUEST_TOO_LARGE`
- **Request ID:** the server generates a request ID and returns it in `X-Request-ID` and in `error.request_id`, including error responses

**Error**
```json
{ "error": { "code": "DOMAIN_NOT_VERIFIED", "message": "Verify this domain first.", "fields": {}, "request_id": "..." } }
```
| Status | Codes |
|---|---|
| 400 | `INVALID_TARGET`, `TOKEN_INVALID`, `INVALID_HOST` |
| 401 | `NOT_SIGNED_IN`, `BAD_CREDENTIALS` |
| 403 | `CSRF_FAILED`, `REGISTRATION_CLOSED`, `DOMAIN_NOT_VERIFIED` |
| 404 | `NOT_FOUND` |
| 405 | `METHOD_NOT_ALLOWED` |
| 413 | `REQUEST_TOO_LARGE` |
| 409 | `SCAN_ALREADY_ACTIVE`, `ACCOUNT_EXISTS`, `PROJECT_EXISTS` |
| 422 | `VALIDATION_ERROR` |
| 429 | `RATE_LIMITED` (with `Retry-After`) |
| 500 | `INTERNAL_ERROR` |
| 501 | `NOT_IMPLEMENTED` |
| 503 | `AI_UNAVAILABLE`, `EMAIL_NOT_CONFIGURED`, `SERVICE_UNAVAILABLE` |

## Endpoints
| Method and path | Body or query | Success |
|---|---|---|
| `GET /health` | â€“ | 200 status |
| `GET /auth/session` | â€“ | 200 user or null, `csrf_token`, `registration_open`, `email_enabled` |
| `POST /auth/register` | name, email, password, accept_terms | 201, signs in |
| `POST /auth/login` | email, password | 200, sets cookie |
| `POST /auth/logout` | â€“ | 204 |
| `POST /auth/forgot-password` | email | 503 `EMAIL_NOT_CONFIGURED` for every address when email is not configured; otherwise 202 for every address (no account-existence leak) |
| `POST /auth/reset-password` | token, password | 204, ends all sessions |
| `GET /me` | - | 200 `MeResponse` `{id,email,name,theme,notify_scan,notify_findings}` (401 if not signed in) |
| `PATCH /me` | any subset of `name`, `theme` (`dark`|`light`|`system`), `notify_scan` (bool), `notify_findings` (bool) | 200 `MeResponse`; 401/403/422. Name is trimmed, 1-100 chars, rejects control chars (Unicode Cc) and bidi/format chars (`U+202A-U+202E,U+2066-U+2069,U+200E/U+200F`). Unknown fields rejected. No-op (no real change) makes no audit/write. |
| `DELETE /me` | `{"password": string}` (min 12) | 204 + session cookie cleared. Auth checked before body validation (signed-out/missing/invalid body => 401 `NOT_SIGNED_IN`). Wrong password => 401 `BAD_CREDENTIALS` (rate-limited 5/15 min per user; 429 + `Retry-After`). Active queued/running owned scan => 409 `SCAN_IN_PROGRESS` (nothing deleted). 403 CSRF/origin, 422 invalid/unknown fields. Deletion is atomic in DB; audit PII (email/name/ip targets) scrubbed; report PDFs removed best-effort after commit. |
| `POST /me/password` | current_password, new_password | 204; verifies current password, validates new password, ends other sessions, rotates current-session CSRF token (client must refetch `/auth/session`). Wrong current password rate-limited (5/15 min per user) => 401, 429 + `Retry-After`, 422 weak/invalid. |
| `GET /me/sessions` | - | 200 `{items:[{id,user_agent,created_at,last_seen_at,expires_at,current}]}` (current device flagged) |
| `DELETE /me/sessions/{id}` | - | 204. Ownership enforced (non-owned/missing => 404). Revoking current session clears session cookie (signs out). 401/403 as normal. |
| `GET /dashboard/summary` | - | user-scoped SQL aggregates: totals, severity, open_critical/high, resolved, recent_scans, projects summary, events (status changes + scan completions, max 10), trend (last 14 completed scans) |
| `GET /projects` | q, verified | list |
| `POST /projects` | name, domain | 201 with token |
| `GET /projects/{id}` | â€“ | project, trend |
| `PATCH /projects/{id}` | name | 200 (domain cannot change) |
| `DELETE /projects/{id}` | â€“ | 204 |
| `POST /projects/{id}/verify` | method: `dns` or `file` | 200 result (`verified`, `method`, `message`) |
| `GET /scans` | project_id, status, sort, page, page_size | list (invalid status -> 422) |
| `POST /scans`| project_id, path, authorized: true | 202 queued (403 `DOMAIN_NOT_VERIFIED`, 409 active, 429 rate-limited) |
| `GET /scans/{id}` | â€” | detail with `checks` and `findings` arrays |
| `POST /scans/{id}/cancel` | â€” | 202 (queued -> cancelled, running -> cancel requested) |
| \POST /scans/{id}/cancel\ | â€” | 202 (queued -> cancelled, running -> cancel requested) |

Worst-case SafeClient budget per scan (Stage 6.3; redirects count as requests): re-verification file fetch (1 + up to 3 redirects = 4) + shared HTTPS page fetch (1) + HTTP no-follow for TLS-003 (1) + security.txt fetch (1) + TLS handshake probe (1 request-unit) = 8 worst-case request-units, within `MAX_REQUESTS_PER_CLIENT=10` and a single 60s total deadline per scan/client. When the budget runs out, the engine must report remaining checks as `error` or `skipped`, never as findings. Query strings are never logged or stored.
| `GET /findings` | project_id, severity, status, category, check_id, sort, page, page_size | list (invalid filters/sort -> 422; sort: severity,-severity,last_seen_at,-last_seen_at,first_seen_at,-first_seen_at; `-severity` = most severe first, `-last_seen_at` = newest first) |
| `GET /findings/{id}` | - | detail, evidence, remediation, occurrences |
| `PATCH /findings/{id}` | status, reason | 200 (Stage 7.2) |
| `GET /reports` | project_id | list |
| `POST /reports` | scan_id (completed) | 201 |
| `GET /reports/{id}` | â€“ | preview data |
| `GET /reports/{id}/download` | â€“ | PDF |
| `DELETE /reports/{id}` | â€“ | 204 |
| `GET /notifications` | unread_only, page, page_size | paginated list, `unread_count` |
| `GET /notifications/unread-count` | - | `{ unread_count }` |
| `PATCH /notifications/{id}/read` | read | 200 notification |
| `POST /notifications/read-all` | - | 204 |
| `DELETE /notifications` | - | 204 (not implemented) |
| `GET /assistant/status` | â€“ | provider, available |
| `GET /assistant/messages` | finding_id | list |
| `POST /assistant/messages` | finding_id, content (max 1000) | 201 answer |

## Example
```http
POST /api/v1/scans
X-CSRF-Token: <token>
Content-Type: application/json

{ "project_id": "â€¦", "path": "/", "authorized": true }
```
`path` starts with `/`, is at most 512 characters, and has no scheme, host, query or fragment.

## Domain verification (Phase 5)

- Domains are normalized with the safe client hostname rules (IDNA 2008/UTS46, lowercase, no IPs/localhost/credentials). Bad domain returns 400 `INVALID_TARGET`. Duplicate domain for the same owner returns 409 `PROJECT_EXISTS`.
- `POST /projects/{id}/verify` is rate-limited to 10 attempts per hour per user (counted before any network call). All verification network calls go through the safe client; a new safe client is used per verification.
- **DNS:** exact domain only. A TXT record on the exact domain must contain a value exactly `cybershield-verify=<token>`.
- **File:** exact domain only, HTTPS, `https://<domain>/.well-known/cybershield.txt`, status 200 only, trimmed body must exactly equal the token. Redirects are never automatic; at most 3 same-hostname redirects with full safe-client checks on each, never https down to http.
- Verification failures return 200 with `{"verified":false,"method":"...","message":"..."}` and a plain message (no resolved IPs/internal errors). Ownership is enforced on every project query; other users get 404.

## Local password reset

When `EMAIL_ENABLED=false`, `POST /auth/forgot-password` returns 503 `EMAIL_NOT_CONFIGURED` for every address. A trusted local operator can create a one-time reset link (token hashed in DB, single use, 30 minutes):

```powershell
uv run python -m app.cli reset-link --email you@example.com
```
