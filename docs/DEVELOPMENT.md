# Development

## Install
Git, Node.js 24 LTS, Python 3.13, [uv](https://docs.astral.sh/uv/), a code editor. Docker is not needed.

## First session with an AI assistant
```text
Read README.md, SKILL.md, SECURITY.md and everything in docs/.
Summarize the plan and list conflicts or questions. Do not write code yet.
```

## Daily flow
1. `git switch -c phase/N-name`
2. Build a small piece with its test
3. Run checks
4. Commit with `feat:`, `fix:`, `docs:`, `test:` or `chore:`
5. Merge when the phase exit check passes

## Checks (available after Phase 1)
```bash
# apps/web
npm run lint && npm run typecheck && npm test && npm run build
# apps/api
uv run ruff check . && uv run mypy app && uv run pytest
```

## Generated types
`npm run api:types` writes `src/api/schema.d.ts` from the API's OpenAPI file. Never edit it by hand.

## Mock mode
`VITE_API_MODE=mock` runs the web app without a server and shows a "Demo data" banner. Use reserved names such as `example.com`.

## When something changes
Update the relevant document in the same commit. Record important choices in [DECISIONS](DECISIONS.md) and user-visible changes in `CHANGELOG.md`.

## Configuration note for Phase 1
One `.env` file lives in the project root. Configure the API (`env_file`) and Vite (`envDir`) to read it from there.
