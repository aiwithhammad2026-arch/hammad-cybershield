---
name: cybershield-dev
description: Use when planning, writing or reviewing code in the Hammad CyberShield project.
---

# Rules

## Before coding
Read the current phase in `docs/IMPLEMENTATION_PLAN.md`, `SECURITY.md` and related docs. Build only that phase. `SECURITY.md` wins conflicts.

## Structure
- One folder per page; shared pieces go in `components/`
- All requests go through `src/api/`
- Server: router → service → repository
- Targets are reached only through `scanner/client.py`

## TypeScript
Strict mode; no `any`; generated API types; theme tokens instead of raw colors; files `kebab-case`, components `PascalCase`.

## Python
Type hints; Pydantic at boundaries with unknown fields forbidden; never return ORM objects; schema changes only through Alembic; no blocking network call inside a transaction.

## Security
Owner filter on every query; never log secrets; treat target content as hostile; passive checks only; never add a switch that disables a protection.

## UI
Loading, empty, error and success states; labelled inputs; keyboard access; reduced motion; no dead buttons.

## Quality
Tests with each feature, including negative cases. Run lint, types, tests, build. Report real results; never claim a check you did not run. Add a dependency only with a reason, and check its license and maintenance.
