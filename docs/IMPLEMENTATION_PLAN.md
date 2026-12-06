# Implementation Plan

One phase at a time. Stop for approval after each.

| Phase | Build | Exit check |
|---|---|---|
| 0 | Git repository, review documents, record open questions | You approve scope |
| 1 | Skeleton: web, API, config, SQLite, migration, lint, tests, CI, lockfiles | Health check shows in the browser; CI green |
| 2 | API contract: schemas for all endpoints, stubs return 501, generated types | Types build; contract matches API doc |
| 3 | Design system, themes, layouts, router, shared components, mock API | All routes open; keyboard and both themes work |
| 4 | Security core and auth: sessions, CSRF, headers, host check, rate limits, auth pages | Auth security tests pass |
| 5 | Projects and verification (safe client built **first**) | SSRF tests pass |
| 6 | Worker, checks, scanner page, history, scan detail | A real scan of your own verified site completes |
| 7 | Findings lifecycle, vulnerabilities, dashboard | Resolve and reopen tests pass |
| 8 | Reports and notifications | PDF escapes hostile text |
| 9 | Settings and account deletion | Data and files are removed |
| 10 | AI assistant (optional provider) | Works with `none`; injection tests pass |
| 11 | Hardening, accessibility, performance, backup and restore, demo build | Release checklist complete |

> Status: Phase 9 implemented on `phase/9-settings` (pending merge). Email change and email notifications are deferred.

### Phase 6 delivered (on `phase/6-scanner`, not merged)
- DB-backed scan queue/worker with atomic claim (2 running max), heartbeat, stale-scan handling, cancel, and re-verification before checks.
- SafeClient-only target networking: DNS/IP guard, redirect limits, TLS probe, request budget/deadline, sanitized logging/evidence.
- 13 passive checks from `docs/MASTER_PROMPT.md`: TLS-001..003, HDR-001..005, CKE-001..003, INF-001..002.
- Real `/scanner`, `/scans`, `/scans/:id` pages: verified project picker, auth checkbox, polling, cancel, 13 check rows, findings with evidence/fix advice, severity counts, friendly scan error messages, plain-text rendering.
- Demo mode remains separate and never calls the real API.

### Phase 7 delivered (on `phase/7-findings`, not merged)
- Findings read API: ownership-scoped list/detail with validated filters (`project_id`, `severity`, `status`, `category`, `check_id`), pagination, severity-rank sort (`-severity` = most severe first), and single-source backend remediation by check ID.
- Findings status lifecycle: guarded PATCH transitions with 409 conflict protection, CSRF, audit on real changes only, manual `resolved` forbidden (scan-only), reason required for `false_positive`/`accepted_risk` (3-500 chars, control chars stripped). Scanner reopens only `resolved`; `false_positive`/`accepted_risk` remain but occurrences/`last_seen_at` still recorded.
- Dashboard summary API: user-scoped SQL aggregates (totals/severity/open+resolved, recent scans, project summary, recent events, 14-scan trend), no whole-table loads.
- Web: real `/vulnerabilities` list + `/vulnerabilities/:id` detail with status-change dialog (accessible), real `/dashboard` (cards/severity/trend/recent scans/projects/events/empty states), hostile text rendered as plain text, overflow-safe evidence/detail layout, demo mode separate.

### Phase 8 delivered (merged to `main`)
- PDF reports (server-side snapshot, owner-only download, safe file names, 10/hour rate limit) and in-app notifications (scan completed/failed, new critical/high) with unread count + mark-read.
- Real `/reports` and `/notifications` pages; hostile text escaped in PDFs; no secrets/URLs with query strings in notification payloads.

### Phase 9 delivered (on `phase/9-settings`, pending merge)
- API: `PATCH /me` profile/preferences (validated name/theme/notify flags, no-op no audit), `POST /me/password` (current-password check, rate-limited, rotates current-session CSRF), sessions list/revoke (revoking current session clears cookie), `DELETE /me` (auth-before-body, password + rate limit, 409 when active scan, atomic DB delete/cascade + audit PII scrub + anonymized deletion audit row, report PDFs/temp cleanup after commit).
- Web: real `/settings` (profile, password, sessions, danger-zone delete with confirm word) with accessible states and sign-out handling.
- Deferred: email change and email notifications.

## Release checklist
- [ ] All tests in [TESTING](TESTING.md) pass
- [ ] Dependency audits reviewed
- [ ] Backup restored successfully
- [ ] No secrets in Git history
- [ ] README commands verified on a clean machine
- [ ] Terms reviewed

## Smallest useful milestone
Phases 0 to 6: sign in, verify a domain, scan it, read results.

## Before Phase 6
You need a hostname you control. A free GitHub Pages site can work with the file method (add a `.nojekyll` file so `.well-known` is published). Confirm your host's rules allow it.

## Prompt for each phase
```text
Read SKILL.md, SECURITY.md and the documents relevant to Phase N.
Implement Phase N only. Run all checks and show real results.
List changed files and open questions, then stop.
```
