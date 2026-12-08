import logging
import os
from datetime import datetime

SUBDIRS = ["memory", "artifacts", "volatile", "findings", "report", "logs"]


def create_case(case_id, base="."):
    # Create the Case_<ID> directory and all required evidence subdirectories.
    case_dir = os.path.join(base, "Case_" + case_id)
    for d in SUBDIRS:
        os.makedirs(os.path.join(case_dir, d), exist_ok=True)
    return case_dir


def setup_logger(case_dir):
    # Configure logging to write to logs/collection.log and stdout.
    log_file = os.path.join(case_dir, "logs", "collection.log")
    fmt = "%(asctime)s | %(levelname)s | %(message)s"
    logging.basicConfig(
        level=logging.INFO,
        format=fmt,
        handlers=[logging.FileHandler(log_file), logging.StreamHandler()],
    )


def main():
    # Prompt for a case ID, initialize the case folder and logger, and log start time.
    case_id = input("Enter case ID: ").strip()
    case_dir = create_case(case_id)
    setup_logger(case_dir)
    logging.info("Case %s started at %s", case_id, datetime.now().isoformat())
    # later: phase 1 identify, phase 2 memory, phase 3 volatile, ...


if __name__ == "__main__":
    main()