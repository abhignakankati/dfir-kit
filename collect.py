import logging
import os
import sys
from datetime import datetime

from modules.hashing import write_manifest
from modules.os_detect import check_environment

SUBDIRS = ["memory", "artifacts", "volatile", "findings", "report", "logs"]

CONFIG = {
    "winpmem": os.path.join("tools", "winpmem", "winpmem.exe"),
    "kape": os.path.join("tools", "kape", "kape.exe"),
    "yara_rules": os.path.join("yara_rules", "eicar.yar"),
}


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


def run_pipeline(case_dir, cfg):
    # Run the DFIR collection and analysis phases in order of volatility.
    logging.info("PHASE 1: identify system")
    check_environment(case_dir)

    logging.info("PHASE 2: memory (pending Person 2 memory.py)")
    logging.info("PHASE 3: volatile data (pending Person 2 volatile_data.py)")
    logging.info("PHASE 4: disk artifacts (pending Person 2 artifacts.py)")
    logging.info("PHASE 5: detection (pending Stage C modules)")

    logging.info("PHASE 6: hashing and report")
    count = write_manifest(case_dir)
    logging.info("Manifest written for %d file(s)", count)


def main():
    # Prompt for a case ID, initialize the case folder, and run the pipeline.
    case_id = input("Enter case ID: ").strip()
    if not case_id:
        print("Case ID cannot be empty.")
        sys.exit(1)

    case_dir = create_case(case_id)
    setup_logger(case_dir)
    logging.info("Case %s started at %s", case_id, datetime.now().isoformat())

    try:
        run_pipeline(case_dir, CONFIG)
    except PermissionError:
        sys.exit(1)


if __name__ == "__main__":
    main()