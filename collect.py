import argparse
import importlib
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone

from modules.correlate import build_correlations
from modules.custody import log_step
from modules.hashing import write_manifest, write_report_hash
from modules.os_detect import check_environment
from modules.report import build_report
from modules.timeline import build_timeline

APP_DIR = os.path.dirname(
    os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__)
)

SUBDIRS = ["memory", "artifacts", "volatile", "findings", "report", "logs"]

CONFIG = {
    "winpmem": os.path.join(APP_DIR, "tools", "winpmem", "winpmem.exe"),
    "kape": os.path.join(APP_DIR, "tools", "kape", "kape.exe"),
    "yara_rules": os.path.join(APP_DIR, "yara_rules"),
    "ioc_dir": os.path.join(APP_DIR, "iocs"),
    "tool_version": "v1.0-dev",
}


def resolve_winpmem(configured_path):
    # Return configured WinPmem path, or auto-detect a *.exe inside tools/winpmem/.
    if os.path.exists(configured_path):
        return configured_path
    winpmem_dir = os.path.dirname(configured_path)
    if os.path.isdir(winpmem_dir):
        exes = sorted(fn for fn in os.listdir(winpmem_dir) if fn.lower().endswith(".exe"))
        preferred = [fn for fn in exes if "winpmem" in fn.lower()]
        pick = (preferred or exes or [None])[0]
        if pick:
            return os.path.join(winpmem_dir, pick)
    return configured_path


def sanitize_case_id(case_id):
    # Strip unsafe path characters so Case_<ID> stays strictly inside base.
    return re.sub(r"[^A-Za-z0-9._-]+", "_", case_id.strip()).strip("._-")


def create_case(case_id, base=None):
    # Create a unique Case_<ID> directory and all required evidence subdirectories.
    safe_id = sanitize_case_id(case_id)
    if not safe_id:
        raise ValueError("Case ID must contain letters or digits.")
    root = APP_DIR if base is None else base
    case_dir = os.path.join(root, "Case_" + safe_id)
    if os.path.exists(case_dir):
        suffix = datetime.now().strftime("%Y%m%d_%H%M%S")
        case_dir = os.path.join(root, f"Case_{safe_id}_{suffix}")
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


# Explicit module names keep optional imports visible to PyInstaller.
# Import lazily so a missing optional dependency does not prevent other phases.
PHASE_MODULES = (
    ("modules.memory", "capture_memory"),
    ("modules.volatile_data", "collect_volatile"),
    ("modules.artifacts", "collect_kape"),
    ("modules.yara_scan", "scan_folder"),
    ("modules.evtx_parser", "scan_event_logs"),
    ("modules.sigma_scan", "scan_sigma_logs"),
    ("modules.persistence", "scan_persistence"),
    ("modules.ioc_scan", "scan_iocs"),
    ("modules.correlate", "build_correlations"),
    ("modules.pdf_report", "build_pdf_report"),
)


def _import_phase_module(module_name):
    if module_name == "modules.memory":
        import modules.memory as mod
    elif module_name == "modules.volatile_data":
        import modules.volatile_data as mod
    elif module_name == "modules.artifacts":
        import modules.artifacts as mod
    elif module_name == "modules.yara_scan":
        import modules.yara_scan as mod
    elif module_name == "modules.evtx_parser":
        import modules.evtx_parser as mod
    elif module_name == "modules.sigma_scan":
        import modules.sigma_scan as mod
    elif module_name == "modules.persistence":
        import modules.persistence as mod
    elif module_name == "modules.ioc_scan":
        import modules.ioc_scan as mod
    elif module_name == "modules.correlate":
        import modules.correlate as mod
    elif module_name == "modules.pdf_report":
        import modules.pdf_report as mod
    else:
        mod = importlib.import_module(module_name)
    return mod


def _load_step(module_name, func_name):
    # Log the real import failure, including the missing dependency or DLL.
    try:
        mod = _import_phase_module(module_name)
        fn = getattr(mod, func_name)
        if not callable(fn):
            raise TypeError(f"{module_name}.{func_name} is not callable")
        return fn
    except Exception as exc:
        logging.exception("Unable to load %s.%s: %s", module_name, func_name, exc)
        return None


def check_modules():
    # Diagnostic only: imports modules, but does not start collection or create a case.
    print(f"Python: {sys.version.split()[0]}")
    print(f"Application directory: {APP_DIR}")
    print(f"Packaged executable: {getattr(sys, 'frozen', False)}")
    print("Checking collection and analysis modules...")
    passed = 0
    for module_name, func_name in PHASE_MODULES:
        fn = _load_step(module_name, func_name)
        if fn is None:
            print(f"[FAIL] {module_name}.{func_name}", flush=True)
        else:
            print(f"[OK]   {module_name}.{func_name}", flush=True)
            passed += 1
    total = len(PHASE_MODULES)
    print(f"Module imports: {passed}/{total} passed.")
    print("No forensic collection was performed.")
    return passed == total


def _update_case_meta(case_dir, updates):
    # Persist structured case provenance and per-stage statuses in logs/case_meta.json.
    meta_path = os.path.join(case_dir, "logs", "case_meta.json")
    os.makedirs(os.path.dirname(meta_path), exist_ok=True)
    data = {}
    if os.path.exists(meta_path):
        try:
            with open(meta_path, encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            pass
    stages = dict(data.get("stages") or {})
    if "stages" in updates:
        stages.update(updates["stages"])
    data.update(updates)
    if stages:
        data["stages"] = stages
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return data


def _run_step(case_dir, step, tool, fn, *args):
    # Execute a phase function inside try/except and record outcome in custody.json.
    try:
        result = fn(*args)
        detail = str(result) if result is not None else "completed"
        log_step(case_dir, step, tool, "ok", detail)
        _update_case_meta(case_dir, {"stages": {step: "completed"}})
        logging.info("Completed %s (%s)", step, tool)
        return True
    except Exception as exc:
        logging.exception("Phase %s (%s) failed: %s", step, tool, exc)
        log_step(case_dir, step, tool, "error", str(exc))
        _update_case_meta(case_dir, {"stages": {step: "failed"}})
        return False


def _run_tool_phase(case_dir, step, tool, module_name, func_name, bin_path):
    # Run a phase backed by an external binary if both module and binary exist.
    fn = _load_step(module_name, func_name)
    if fn is None:
        logging.warning("%s not available yet; skipping %s.", module_name, step)
        log_step(case_dir, step, tool, "skipped", f"{module_name} not ready")
        _update_case_meta(case_dir, {"stages": {step: "skipped"}})
        return False
    if not os.path.exists(bin_path):
        logging.warning("%s binary missing at %s; skipping %s.", tool, bin_path, step)
        log_step(case_dir, step, tool, "skipped", f"missing {bin_path}")
        _update_case_meta(case_dir, {"stages": {step: "skipped"}})
        return False
    return _run_step(case_dir, step, tool, fn, case_dir, bin_path)


def _run_case_phase(case_dir, step, tool, module_name, func_name, *extra_args):
    # Run a module function that takes case_dir (plus optional args) if available.
    fn = _load_step(module_name, func_name)
    if fn is None:
        logging.warning("%s.%s not available yet; skipping %s.", module_name, func_name, step)
        log_step(case_dir, step, tool, "skipped", f"{func_name} not ready")
        _update_case_meta(case_dir, {"stages": {step: "skipped"}})
        return False
    return _run_step(case_dir, step, tool, fn, case_dir, *extra_args)


def run_phase_yara(case_dir, cfg):
    # Run YARA scan over artifacts first, then memory dumps if present.
    fn = _load_step("modules.yara_scan", "scan_folder")
    rules_file = cfg.get("yara_rules", "")
    if fn is None:
        logging.warning("modules.yara_scan unavailable (check yara-python); skipping YARA.")
        log_step(case_dir, "phase_5_yara", "yara_scan", "skipped", "yara_scan unavailable")
        return False
    if not os.path.exists(rules_file):
        logging.warning("YARA rules missing at %s; skipping YARA.", rules_file)
        log_step(case_dir, "phase_5_yara", "yara_scan", "skipped", f"missing {rules_file}")
        return False

    ok = _run_step(
        case_dir,
        "phase_5_yara",
        "yara_scan",
        fn,
        rules_file,
        os.path.join(case_dir, "artifacts"),
        os.path.join(case_dir, "findings", "yara.json"),
    )
    mem_dir = os.path.join(case_dir, "memory")
    if os.path.isdir(mem_dir) and os.listdir(mem_dir):
        _run_step(
            case_dir,
            "phase_5_yara_memory",
            "yara_scan",
            fn,
            rules_file,
            mem_dir,
            os.path.join(case_dir, "findings", "yara_memory.json"),
        )
    for idx, extra_dir in enumerate(cfg.get("scan_dirs") or (), start=1):
        if os.path.isdir(extra_dir):
            _run_step(
                case_dir,
                f"phase_5_yara_extra_{idx}",
                "yara_scan",
                fn,
                rules_file,
                extra_dir,
                os.path.join(case_dir, "findings", f"yara_extra_{idx}.json"),
            )
    return ok


def run_pipeline(case_dir, cfg):
    # Run the DFIR collection and analysis phases in order of volatility.
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _update_case_meta(
        case_dir,
        {
            "mode": "Mode A (Live Windows Collection & Analysis)",
            "examiner": cfg.get("examiner", "Unspecified"),
            "device_id": cfg.get("device_id", ""),
            "started_at_utc": started_at,
            "tool_version": cfg.get("tool_version", "v1.0-dev"),
        },
    )

    logging.info("[1/6] Identifying system environment...")
    check_environment(case_dir)
    log_step(case_dir, "phase_1_identify", "os_detect", "ok", "Environment verified")
    _update_case_meta(case_dir, {"stages": {"phase_1_identify": "completed"}})

    logging.info("[2/6] Capturing physical memory (WinPmem)...")
    winpmem_bin = resolve_winpmem(cfg["winpmem"])
    _run_tool_phase(case_dir, "phase_2_memory", "winpmem", "modules.memory", "capture_memory", winpmem_bin)

    logging.info("[3/6] Collecting volatile data (processes, network, users, tasks, services)...")
    _run_case_phase(case_dir, "phase_3_volatile", "volatile_data", "modules.volatile_data", "collect_volatile")

    logging.info("[4/6] Collecting disk artifacts (KAPE)...")
    _run_tool_phase(case_dir, "phase_4_artifacts", "kape", "modules.artifacts", "collect_kape", cfg["kape"])

    logging.info("[5/6] Running detection (YARA, EVTX, Sigma, Persistence, IOC)...")
    run_phase_yara(case_dir, cfg)
    _run_case_phase(case_dir, "phase_5_evtx", "evtx_parser", "modules.evtx_parser", "scan_event_logs")
    _run_case_phase(case_dir, "phase_5_sigma", "sigma_scan", "modules.sigma_scan", "scan_sigma_logs")
    _run_case_phase(case_dir, "phase_5_persistence", "persistence", "modules.persistence", "scan_persistence")
    if os.path.isdir(cfg.get("ioc_dir", "")):
        _run_case_phase(case_dir, "phase_5_ioc", "ioc_scan", "modules.ioc_scan", "scan_iocs", cfg["ioc_dir"])
    else:
        _update_case_meta(case_dir, {"stages": {"phase_5_ioc": "not_applicable"}})

    mem_fn = _load_step("modules.memory", "analyze_memory_dump")
    if mem_fn is not None and os.path.isdir(os.path.join(case_dir, "memory")) and os.listdir(os.path.join(case_dir, "memory")):
        mem_status = mem_fn(case_dir)
        _update_case_meta(case_dir, {"stages": {"phase_5_volatility": "completed" if mem_status.get("available") else "skipped"}})

    _finalize(case_dir, cfg)


def _finalize(case_dir, cfg, extra_info=None):
    # Build timeline, correlate findings, write SHA-256 manifest, and generate HTML + PDF reports.
    logging.info("[6/6] Building timeline, hashing evidence, and generating HTML/PDF reports...")
    _run_step(case_dir, "phase_6_timeline", "timeline", build_timeline, case_dir)
    _run_step(case_dir, "phase_6_correlate", "correlate", build_correlations, case_dir)
    finished_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = _update_case_meta(case_dir, {"finished_at_utc": finished_at})

    logging.info("Finalizing custody log and writing SHA-256 manifest...")
    case_id = os.path.basename(os.path.abspath(case_dir)).removeprefix("Case_")
    case_info = {
        "case_id": case_id,
        "generated_at": finished_at,
        "started_at": meta.get("started_at_utc", ""),
        "examiner": cfg.get("examiner") or meta.get("examiner", "Unspecified"),
        "device_id": cfg.get("device_id") or meta.get("device_id", ""),
        "tool_version": cfg.get("tool_version", "v1.0-dev"),
    }
    case_info.update(extra_info or {})
    report_path, report_err = None, None
    try:
        report_path = build_report(case_dir, case_info)   # all logging happens BEFORE hashing
    except Exception as exc:
        report_err = exc
        logging.exception("Report generation failed: %s", exc)
    logging.shutdown()
    logging.disable(logging.CRITICAL)                      # nothing may touch logs/ after hashing
    count = write_manifest(case_dir)
    write_report_hash(case_dir)
    logging.disable(logging.NOTSET)
    if report_err:
        print(f"\nCase hashed ({count} file(s)), but report generation failed: {report_err}")
    else:
        pdf_path = os.path.join(os.path.dirname(report_path), "report.pdf")
        print(f"\nDone! Case saved to {case_dir} ({count} file(s) hashed). Reports: {report_path} | {pdf_path}")


def run_pipeline_mode_b(case_dir, cfg):
    # Mode B: run detection on files already copied by linux_collect.sh (no RAM, no live tools).
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _update_case_meta(
        case_dir,
        {
            "mode": "Mode B (Offline Boot/Image Analysis)",
            "examiner": cfg.get("examiner", "Unspecified"),
            "device_id": cfg.get("device_id", ""),
            "started_at_utc": started_at,
            "tool_version": cfg.get("tool_version", "v1.0-dev"),
            "stages": {
                "phase_2_memory": "not_applicable",
                "phase_3_volatile": "not_applicable",
            },
        },
    )
    log_step(case_dir, "phase_1_identify", "linux_collect", "ok", "Offline disk copied read-only")
    _update_case_meta(case_dir, {"stages": {"phase_1_identify": "completed"}})
    logging.info("[Mode B] Running detection (YARA, EVTX, Sigma, Persistence, IOC) on copied files...")
    run_phase_yara(case_dir, cfg)
    _run_case_phase(case_dir, "phase_5_evtx", "evtx_parser", "modules.evtx_parser", "scan_event_logs")
    _run_case_phase(case_dir, "phase_5_sigma", "sigma_scan", "modules.sigma_scan", "scan_sigma_logs")
    _run_case_phase(case_dir, "phase_5_persistence", "persistence", "modules.persistence", "scan_persistence")
    if os.path.isdir(cfg.get("ioc_dir", "")):
        _run_case_phase(case_dir, "phase_5_ioc", "ioc_scan", "modules.ioc_scan", "scan_iocs", cfg["ioc_dir"])
    else:
        _update_case_meta(case_dir, {"stages": {"phase_5_ioc": "not_applicable"}})
    _finalize(
        case_dir,
        cfg,
        {
            "hostname": "Offline disk (not booted)",
            "os_version": "Windows disk mounted read-only from Linux live USB",
            "mode_note": "Mode B (boot mode): evidence copied from a powered-off disk mounted read-only. "
            "No RAM capture and no live volatile data (processes, connections) are available.",
        },
    )


def parse_args(argv=None):
    # Parse optional CLI arguments such as --case-id, --mode-b, --scan-dir, and metadata flags.
    parser = argparse.ArgumentParser(description="Portable DFIR Kit Live Collector (Mode A)")
    parser.add_argument("--case-id", help="Case identifier (prompted if omitted)")
    parser.add_argument("--examiner", default="", help="Examiner name or ID for custody metadata")
    parser.add_argument("--device-id", default="", help="Source device or evidence asset identifier")
    parser.add_argument("--ioc-dir", default="", help="Optional directory of offline IOC files")
    parser.add_argument("--check-modules", action="store_true",
                        help="Check optional module imports without collecting evidence")
    parser.add_argument("--scan-dir", action="append", default=[],
                        help="Extra folder for YARA scan (e.g. C:\\TestLab)")
    parser.add_argument("--mode-b", action="store_true",
                        help="Mode B: run detection on an existing Case folder made by linux_collect.sh")
    parser.add_argument("--case-dir", help="Existing Case_<ID> folder (required with --mode-b)")
    return parser.parse_args(argv)


def main(argv=None):
    # Prompt for a case ID (or read --case-id), initialize case folder, and run pipeline.
    args = parse_args(argv)
    if args.check_modules:
        sys.exit(0 if check_modules() else 1)
    run_cfg = dict(CONFIG)
    if args.scan_dir:
        run_cfg["scan_dirs"] = args.scan_dir
    if args.examiner:
        run_cfg["examiner"] = args.examiner
    if args.device_id:
        run_cfg["device_id"] = args.device_id
    if args.ioc_dir:
        run_cfg["ioc_dir"] = args.ioc_dir
    if args.mode_b:
        return main_mode_b(args.case_dir, run_cfg)
    raw_id = (args.case_id or input("Enter case ID: ")).strip()
    try:
        case_dir = create_case(raw_id)
    except (ValueError, OSError) as exc:
        print(f"ERROR: Could not create case folder: {exc}")
        sys.exit(1)

    setup_logger(case_dir)
    logging.info("Case %s started at %s (case_dir=%s)", raw_id, datetime.now().isoformat(), case_dir)

    try:
        run_pipeline(case_dir, run_cfg)
    except PermissionError:
        log_step(case_dir, "phase_1_identify", "os_detect", "error", "Not Administrator")
        sys.exit(1)
    except KeyboardInterrupt:
        logging.warning("Collection interrupted by operator.")
        log_step(case_dir, "pipeline", "collect", "error", "Interrupted by operator")
        sys.exit(130)
    except Exception as exc:
        logging.exception("Unexpected pipeline error: %s", exc)
        log_step(case_dir, "pipeline", "collect", "error", str(exc))
        sys.exit(1)


def main_mode_b(case_dir, cfg=None):
    # Validate the Case folder from linux_collect.sh, then run the Mode B pipeline.
    if not case_dir or not os.path.isdir(os.path.join(case_dir, "artifacts")):
        print("ERROR: --mode-b needs --case-dir pointing to a Case_<ID> folder containing artifacts/")
        sys.exit(1)
    case_dir = os.path.abspath(case_dir)
    for d in SUBDIRS:
        os.makedirs(os.path.join(case_dir, d), exist_ok=True)
    setup_logger(case_dir)
    logging.info("Mode B analysis started at %s (case_dir=%s)", datetime.now().isoformat(), case_dir)
    try:
        run_pipeline_mode_b(case_dir, cfg or CONFIG)
    except Exception as exc:
        logging.exception("Unexpected Mode B error: %s", exc)
        log_step(case_dir, "pipeline", "collect", "error", str(exc))
        sys.exit(1)


if __name__ == "__main__":
    main()