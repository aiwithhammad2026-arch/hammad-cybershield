import time


def run_worker() -> None:
    # Phase 1 skeleton: worker process entry point exists.
    # Scan processing is implemented in Phase 6.
    print("Worker skeleton started. Scan processing will be implemented in Phase 6.")
    try:
        while True:
            time.sleep(5)
    except KeyboardInterrupt:
        print("Worker stopped.")
