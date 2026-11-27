# Architecture

```mermaid
flowchart LR
  B[Browser: React app] -->|same origin /api/v1| A[FastAPI]
  A --> D[(SQLite)]
  W[Scan worker process] --> D
  W --> S[Safe HTTP client]
  S --> T[Verified public website]
  A -.optional.-> L[Ollama or Gemini]
```

**Style:** modular monolith. Two processes from one codebase: API and worker. In production FastAPI also serves the built web files, so there is one origin and no CORS. In development Vite proxies `/api` to port 8000.

## Folder structure (created during the phases)
```text
hammad-cybershield/
├── apps/
│   ├── web/src/
│   │   ├── main.tsx  router.tsx
│   │   ├── layouts/            AuthLayout, AppLayout, PlainLayout
│   │   ├── pages/              one folder per page: index.tsx + its own components
│   │   ├── components/         shared UI only
│   │   ├── api/                client, per-domain hooks, mock/, schema.d.ts (generated)
│   │   ├── styles/             tokens.css
│   │   └── lib/
│   └── api/
│       ├── app/
│       │   ├── main.py  cli.py  worker.py
│       │   ├── core/           config, security, errors, logging, rate_limit
│       │   ├── db/             session, base
│       │   ├── modules/        auth, projects, scans, findings, reports,
│       │   │                   notifications, assistant, dashboard
│       │   └── scanner/        safety.py, client.py, engine.py, checks/
│       ├── migrations/
│       └── tests/
├── docs/
└── .github/workflows/
```
Each backend module has `router.py`, `service.py`, `repository.py`, `models.py`, `schemas.py` (only those it needs).

## Boundaries
| Part | Does | Must not |
|---|---|---|
| Page | Compose one screen | Call `fetch` directly or import another page |
| Shared component | Display | Fetch data |
| `api/` | All requests, mock or real | Render |
| Router | Validate, respond | Query the database |
| Service | Rules and permissions | Handle HTTP details |
| Repository | Owner-scoped queries | Make decisions |
| `scanner/client.py` | Only way to reach a target | Be bypassed |
| Check | Read a response, return evidence | Open its own connection |

A component used by two pages moves to `components/`.

## Scan flow
1. API checks session, CSRF, ownership, verification, rate limit.
2. Saves a `queued` scan. A unique index allows one active scan per project.
3. Worker claims it with a single atomic `UPDATE`.
4. Worker re-verifies the domain, then runs checks through the safe client.
5. Evidence is redacted; results and notification are saved in one transaction.
6. Web polls every 2 seconds until finished.

## Reliability
- SQLite in WAL mode, foreign keys on, busy timeout, short transactions
- No database transaction stays open during network calls
- Worker writes a heartbeat; stale running scans are marked `failed` after 3 minutes
- Total scan time limit and cooperative cancel
- One failing check records `error` and the others continue
- AI or email failure never fails a scan
- Structured logs with request ID; `GET /health`
- Backups use SQLite's backup API, never a plain file copy of a live database

## When to grow
Move to PostgreSQL and several workers only if you host it for many users. Repositories keep that change contained.
