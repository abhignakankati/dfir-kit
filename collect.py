import importlib
import logging
import os
import sys
from datetime import datetime

from modules.custody import log_step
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
        force=True,
    )


def _load_step(module_name, func_name):
    # Import and return a phase callable, or None if the module is not available yet.
    try:
        mod = importlib.import_module(module_name)
        return getattr(mod, func_name)
    except (ImportError, AttributeError):
        return None


def _run_step(case_dir, step, tool, fn, *args):
    # Execute a phase function inside try/except and record outcome in custody.json.
    try:
        result = fn(*args)
        detail = str(result) if result is not None else "completed"
        log_step(case_dir, step, tool, "ok", detail)
        logging.info("Completed %s (%s)", step, tool)
        return True
    except Exception as exc:
        logging.exception("Phase %s (%s) failed: %s", step, tool, exc)
        log_step(case_dir, step, tool, "error", str(exc))
        return False


def _run_tool_phase(case_dir, step, tool, module_name, func_name, bin_path):
    # Run a phase backed by an external binary if both module and binary exist.
    fn = _load_step(module_name, func_name)
    if fn is None:
        logging.warning("%s not available yet; skipping %s.", module_name, step)
        log_step(case_dir, step, tool, "skipped", f"{module_name} not merged")
        return False
    if not os.path.exists(bin_path):
        logging.warning("%s binary missing at %s; skipping %s.", tool, bin_path, step)
        log_step(case_dir, step, tool, "skipped", f"missing {bin_path}")
        return False
    return _run_step(case_dir, step, tool, fn, case_dir, bin_path)


def run_phase_volatile(case_dir):
    # Collect live volatile system state if volatile_data.py is available.
    fn = _load_step("modules.volatile_data", "collect_volatile")
    if fn is None:
        logging.warning("modules.volatile_data not available yet; skipping volatile collection.")
        log_step(case_dir, "phase_3_volatile", "volatile_data", "skipped", "volatile_data.py not merged")
        return False
    return _run_step(case_dir, "phase_3_volatile", "volatile_data", fn, case_dir)


def run_pipeline(case_dir, cfg):
    # Run the DFIR collection and analysis phases in order of volatility.
    logging.info("[1/6] Identifying system environment...")
    check_environment(case_dir)
    log_step(case_dir, "phase_1_identify", "os_detect", "ok", "Environment verified")

    logging.info("[2/6] Capturing physical memory (WinPmem)...")
    _run_tool_phase(case_dir, "phase_2_memory", "winpmem", "modules.memory", "capture_memory", cfg["winpmem"])

    logging.info("[3/6] Collecting volatile data (processes, network, users, tasks, services)...")
    run_phase_volatile(case_dir)

    logging.info("[4/6] Collecting disk artifacts (KAPE)...")
    _run_tool_phase(case_dir, "phase_4_artifacts", "kape", "modules.artifacts", "collect_kape", cfg["kape"])

    logging.info("[5/6] Detection (pending Stage C modules)...")
    log_step(case_dir, "phase_5_detection", "detection", "skipped", "Stage C modules pending")

    logging.info("[6/6] Finalizing custody log and writing SHA-256 manifest...")
    logging.shutdown()

    count = write_manifest(case_dir)
    print(f"\nDone! Case saved to {case_dir} ({count} file(s) hashed in manifest.sha256).")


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
        log_step(case_dir, "phase_1_identify", "os_detect", "error", "Not Administrator")
        sys.exit(1)


if __name__ == "__main__":
    main()