# Technology Stack

All core tools are free and open source.

## Web
| Tool | Purpose |
|---|---|
| React 19, TypeScript **5.9** (strict) | UI |
| Vite 8, React Router 8 | Build and routing |
| Tailwind CSS 4 | Styling with theme tokens |
| Radix UI, Lucide | Accessible controls and icons |
| Motion | Subtle animation |
| TanStack Query | Server data and polling |
| React Hook Form, Zod | Forms and validation |
| Recharts | Charts |
| openapi-typescript 7 | Types generated from the API |
| Vitest, Testing Library, Playwright | Tests |
| ESLint, typescript-eslint, Prettier | Quality |

**Why TypeScript 5.9 and not 7:** `openapi-typescript` requires 5.x and `typescript-eslint` requires below 6.1.

## Server
| Tool | Purpose |
|---|---|
| Python 3.13 | Language |
| FastAPI, Pydantic 2, Uvicorn | API |
| SQLAlchemy 2, Alembic, SQLite, aiosqlite | Data and migrations |
| argon2-cffi | Password hashing |
| httpx2 | Scanner and AI requests |
| dnspython, cryptography | DNS and certificates |
| ReportLab | PDF |
| pytest, Ruff, mypy, pip-audit | Quality |
| uv | Environments and lockfile |

**Why httpx2:** the original `httpx` has had no stable release since December 2024; `httpx2` is the fork maintained by Pydantic. Check its status again before release.

**Why aiosqlite:** SQLAlchemy async engine uses it for non-blocking SQLite access in FastAPI; Alembic migrations use the sync SQLite driver.

Runtime: **Node.js 24 LTS** (React Router 8 needs at least 22.22).

## Compatibility trial (27 Nov 2026)
| Test | Result |
|---|---|
| Python libraries installed together (Python 3.13) | `pip check`: no broken requirements (uv not tested) |
| Web libraries installed with TypeScript 5.9 | Installed; TypeScript 7 caused a peer conflict |
| httpx2 connecting to a pinned IP with name checking | Correct name connected; wrong name rejected (local test) |

This proves installation and one technique, not a working application. Commit lockfiles in Phase 1.

## AI (optional, off by default)
| `AI_PROVIDER` | Cost and privacy |
|---|---|
| `none` | Free; built-in remediation text only |
| `ollama` | Free and local; needs capable hardware; check the chosen model's license |
| `gemini` | Free tier is not open source, has small quotas, and Google may use prompts for training. Never send private data |

## Not used
| Removed | Reason |
|---|---|
| Next.js | App is behind login; no server rendering or SEO need |
| PostgreSQL, Redis, task queue | SQLite and one worker are enough for one computer |
| Docker (required) | Extra setup for beginners |
| Microservices, Kubernetes, WebSockets | Unneeded complexity |
| Paid APIs or hosting | Project requirement |
