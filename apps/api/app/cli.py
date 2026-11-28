import argparse
import asyncio
import sys


async def _reset_link(email: str) -> int:
    from app.core.config import get_settings
    from app.db.session import get_session_local, reset_db
    from app.modules.auth.service import create_cli_reset_link

    get_settings.cache_clear()
    await reset_db()
    settings = get_settings()
    session_local = get_session_local()
    async with session_local() as db:
        link = await create_cli_reset_link(db, settings=settings, email=email)
    await reset_db()
    if link is None:
        print(f"No account found for {email.strip().lower()}.", file=sys.stderr)
        return 1
    print("One-time password reset link (valid for 30 minutes, single use):")
    print(link)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Hammad CyberShield CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("worker", help="Run the background worker")

    reset = sub.add_parser("reset-link", help="Print a one-time password reset link")
    reset.add_argument("--email", required=True, help="Account email address")

    args = parser.parse_args()

    if args.command == "worker":
        from app.worker import run_worker

        run_worker()
        return

    if args.command == "reset-link":
        raise SystemExit(asyncio.run(_reset_link(args.email)))


if __name__ == "__main__":
    main()
