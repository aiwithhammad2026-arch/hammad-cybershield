# Decisions

| Decision | Why | Revisit when |
|---|---|---|
| Self-hosted first | No VPS or bill; smaller attack surface | You need public users |
| Vite + React instead of Next.js | Logged-in app; one server fewer | Public marketing pages are needed |
| SQLite instead of PostgreSQL | Nothing to install or host | Many concurrent users |
| aiosqlite for async SQLite | SQLAlchemy async engine needs an async SQLite driver; Alembic stays on sync SQLite | PostgreSQL migration or different async driver |
| Database queue instead of Redis | One worker is enough | Several workers or machines |
| httpx2 instead of httpx | Maintenance status | Upstream changes |
| TypeScript 5.9 | Tool compatibility | Generator and linter support newer |
| No email verification | Local accounts; email optional | Public hosting |
| No security score | No agreed method | A method is defined |
| AI optional | Core works free and offline | – |
| Page folders | Easy to find everything for a screen | – |

Open: choose a code license before publishing (for example MIT).
