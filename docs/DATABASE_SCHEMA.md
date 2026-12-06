# Database Schema (SQLite)

Reference design. Alembic migrations implement it. IDs are UUID text; times are UTC ISO 8601 text.

Set on every connection:
```text
PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
```

```sql
CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  theme TEXT NOT NULL DEFAULT 'dark' CHECK (theme IN ('dark','light','system')),
  notify_scan INTEGER NOT NULL DEFAULT 1,
  notify_findings INTEGER NOT NULL DEFAULT 1,
  terms_accepted_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  user_agent TEXT,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE password_resets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT
);
CREATE TABLE projects (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  domain TEXT NOT NULL,
  verification_token TEXT NOT NULL,
  verified_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (owner_id, domain)
);
CREATE TABLE scans (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  path TEXT NOT NULL DEFAULT '/',
  status TEXT NOT NULL CHECK (status IN ('queued','running','completed','failed','cancelled')),
  progress INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  authorized_at TEXT NOT NULL,
  error_code TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  heartbeat_at TEXT,
  finished_at TEXT
);
CREATE UNIQUE INDEX one_active_scan ON scans(project_id) WHERE status IN ('queued','running');
CREATE INDEX scans_queue ON scans(status, created_at);
CREATE TABLE scan_checks (
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  check_id TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('passed','failed','skipped','error')),
  PRIMARY KEY (scan_id, check_id)
);
CREATE TABLE findings (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  check_id TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL CHECK (category IN ('tls','headers','cookies','disclosure')),
  severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  confidence TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved','false_positive','accepted_risk')),
  status_reason TEXT,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  UNIQUE (project_id, check_id, endpoint, subject)
);
CREATE INDEX findings_project_status ON findings(project_id, status);
CREATE INDEX findings_project_severity ON findings(project_id, severity);
CREATE INDEX findings_project_check ON findings(project_id, check_id);
CREATE INDEX findings_project_last_seen ON findings(project_id, last_seen_at);
CREATE TABLE finding_occurrences (
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  evidence TEXT NOT NULL,
  PRIMARY KEY (finding_id, scan_id)
);
CREATE TABLE reports (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  file_name TEXT NOT NULL UNIQUE,
  snapshot TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE notifications (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('scan_completed','scan_failed','new_findings','security')),
  payload TEXT NOT NULL,
  read_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE assistant_messages (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('user','assistant')),
  content TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE audit_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  target TEXT,
  ip TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE rate_limits (
  key TEXT NOT NULL,
  window_start TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (key, window_start)
);
```

## Worker claim query
```text
UPDATE scans SET status='running', started_at=:now, heartbeat_at=:now
WHERE id=(SELECT id FROM scans WHERE status='queued' ORDER BY created_at LIMIT 1)
  AND status='queued'
RETURNING id;
```

## Rules
- Ownership: `findings`, `scans` and `reports` are reached through `projects.owner_id`; filter in every query
- Delete report files when their rows are deleted (project or account removal)
- Retention default: audit logs 90 days, rate limit rows 1 day
- Reports (Phase 8): PDF only, server-side UUID file names, snapshot at creation time; 10 reports/user/hour
- Notifications (Phase 8): in-app only; payload is IDs/counts/status only (no evidence/URLs with query strings/secrets); email notifications deferred to Phase 9

-- Phase 7: findings read indexes (see migration 0005_phase7_findings_indexes.py)

## Notes
- All IDs are UUIDs. Times are ISO 8601 in UTC.
- Keep `sqlite3` in requirements (stdlib) because it is used by the migration runner.
- `scans.project_id` uses `ON DELETE CASCADE` (matches migration/model; no RESTRICT mismatch).
- Deleting a project cascades to scans, findings and reports.
- Account deletion (`DELETE /me`) runs in one DB transaction: blocks if any owned scan is queued/running; scrubs audit PII (clears `ip` on user-owned audit rows, redacts `target` containing the user's email/name, including user_id NULL rows matching the email) and inserts one anonymized `account_delete_success` audit row (`user_id` NULL, no email/name/ip/token); then deletes the user row. FK cascades remove sessions, password_resets, projects, scans, scan_checks, findings, finding_occurrences, reports, and notifications. Report PDF files and leftover `.tmp` files are removed from disk best-effort after commit; startup orphan cleanup removes stray UUID-named PDFs not referenced in DB. Email-keyed rate-limit rows are deleted during account deletion.
- Email change and email notifications are deferred (Phase 9 stores in-app notification preferences only).
