from app.modules.scans.worker import main


def run_worker() -> None:
    main()


if __name__ == "__main__":
    main()
