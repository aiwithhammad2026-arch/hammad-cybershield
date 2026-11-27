import argparse


def main() -> None:
    parser = argparse.ArgumentParser(description="Hammad CyberShield CLI")
    parser.add_argument("command", choices=["worker"], help="Command to run")
    args = parser.parse_args()

    if args.command == "worker":
        from app.worker import run_worker

        run_worker()


if __name__ == "__main__":
    main()
