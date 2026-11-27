# Deployment

## Default: your own computer (free)
After Phase 11: build the web app, run migrations, start the API (serving the built files) and the worker, both bound to `127.0.0.1`. Use `APP_ENV=production`, a strong `SECRET_KEY` and `ALLOWED_HOSTS=localhost,127.0.0.1`.

Browsers differ on `Secure` cookies over `http://localhost`; set `COOKIE_SECURE=false` only for local HTTP.

## Public demo (free)
Publish the **mock-mode** web build to a static host such as Cloudflare Pages. It has no server, accounts or real scanning. Configure the host to serve `index.html` for all routes.

## Not recommended: free-tier public scanner
Free tiers sleep, may erase local files (including SQLite), limit commercial use, and may forbid scanning. A public scanner also needs abuse handling.

## Before hosting for others
HTTPS, a persistent database (likely PostgreSQL), network egress rules, email, monitoring, legal terms, abuse contact and a security review. This is a separate project phase and may cost money.

## Backup
`uv run python -m app.cli backup` (to be built) uses SQLite's online backup. Also back up report files and `.env` securely. Test restoring.
