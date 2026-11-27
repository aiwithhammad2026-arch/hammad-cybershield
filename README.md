# 🛡️ Hammad CyberShield
**AI-Powered Vulnerability Analysis** · *Detect. Analyze. Secure.*

Check websites you own for common security weaknesses, see the evidence, and learn how to fix them. Runs on your own computer: no VPS, no subscription.

> **Status:** documentation only. No application code exists yet.

## Features (v1)
- Domain ownership verification
- 13 passive checks: TLS, security headers, cookies, disclosure
- Findings with evidence, severity, confidence and fix steps
- PDF reports and in-app notifications
- Optional AI explanations (local Ollama, or Gemini free tier)
- Dark and light themes, responsive layout

## Stack
React · TypeScript · Vite · Tailwind CSS · FastAPI · SQLite. Details: [TECH_STACK](docs/TECH_STACK.md)

## Documents (read in this order)
| # | File | Answers |
|---|---|---|
| 1 | [Master prompt](docs/MASTER_PROMPT.md) | What are we building? |
| 2 | [Pages](docs/PAGES.md) | What does each page do? |
| 3 | [Architecture](docs/ARCHITECTURE.md) | How is it organized? |
| 4 | [Tech stack](docs/TECH_STACK.md) | Which tools, and why? |
| 5 | [Database schema](docs/DATABASE_SCHEMA.md) | What is stored? |
| 6 | [API](docs/API_DOCUMENTATION.md) | How do web and server talk? |
| 7 | [Security](SECURITY.md) | What must never go wrong? |
| 8 | [Design system](docs/DESIGN_SYSTEM.md) | How does it look? |
| 9 | [Implementation plan](docs/IMPLEMENTATION_PLAN.md) | What comes next? |
| 10 | [Development](docs/DEVELOPMENT.md) | How do I work? |
| 11 | [Testing](docs/TESTING.md) | How do I know it works? |
| 12 | [Deployment](docs/DEPLOYMENT.md) | How do I run and share it? |

Also: [SKILL.md](SKILL.md) (coding rules), [Decisions](docs/DECISIONS.md), [Changelog](CHANGELOG.md).

## Quick start
Install Git, Node.js 24 LTS, Python 3.13 and [uv](https://docs.astral.sh/uv/). Then follow Phase 1 in the [plan](docs/IMPLEMENTATION_PLAN.md).

These commands work **after Phase 1** creates the code:
```bash
cp .env.example .env

# terminal 1: API (from apps/api)
uv sync
uv run alembic upgrade head
uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# terminal 2: scan worker (from apps/api)
uv run python -m app.cli worker

# terminal 3: web (from apps/web)
npm install
npm run dev
```

## Responsible use
Scan only systems you own or have written permission to test. A clean result does not mean a site is secure: v1 checks a limited list.
