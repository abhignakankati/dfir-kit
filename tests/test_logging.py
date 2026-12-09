import json
import logging

import collect
from modules.hashing import verify_manifest


def test_create_case_and_logger(tmp_path):
    # Verify create_case builds all 6 subdirs and setup_logger writes collection.log.
    case_dir = collect.create_case("LOG1", base=str(tmp_path))
    for sub in collect.SUBDIRS:
        assert (tmp_path / "Case_LOG1" / sub).is_dir()

    collect.setup_logger(case_dir)
    logging.info("logger check line")
    logging.shutdown()

    log_text = (tmp_path / "Case_LOG1" / "logs" / "collection.log").read_text(encoding="utf-8")
    assert "logger check line" in log_text


def test_pipeline_handles_phase_error_and_hashes(tmp_path, monkeypatch):
    # Verify a failing phase is logged in custody.json without crashing and manifest stays valid.
    case_dir = collect.create_case("PIPE1", base=str(tmp_path))
    collect.setup_logger(case_dir)
    logging.info("Case PIPE1 started")

    monkeypatch.setattr(collect, "check_environment", lambda _dir: None)

    def broken_volatile(_dir):
        raise RuntimeError("simulated volatile failure")

    def fake_load_step(module_name, func_name):
        if module_name == "modules.volatile_data":
            return broken_volatile
        return None

    monkeypatch.setattr(collect, "_load_step", fake_load_step)

    cfg = {"winpmem": "missing.exe", "kape": "missing_kape.exe", "yara_rules": "missing.yar"}
    collect.run_pipeline(case_dir, cfg)

    custody = json.loads((tmp_path / "Case_PIPE1" / "logs" / "custody.json").read_text(encoding="utf-8"))
    statuses = {entry["step"]: entry["status"] for entry in custody}
    assert statuses["phase_1_identify"] == "ok"
    assert statuses["phase_2_memory"] == "skipped"
    assert statuses["phase_3_volatile"] == "error"
    assert verify_manifest(case_dir) == []