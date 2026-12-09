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

def test_pipeline_runs_detection_timeline_and_report(tmp_path, monkeypatch):
    # Verify Phase 5 (YARA/EVTX) and Phase 6 (timeline, manifest, report) work together.
    case_dir = collect.create_case("PIPE2", base=str(tmp_path))
    collect.setup_logger(case_dir)
    rules = tmp_path / "dummy.yar"
    rules.write_text("rule Dummy { condition: false }", encoding="utf-8")

    monkeypatch.setattr(collect, "check_environment", lambda _dir: None)

    def fake_yara(rules_file, target, out_json):
        finding = [{
            "id": "YARA-0001", "source": "yara", "timestamp": "2026-12-09T10:00:00Z",
            "severity": "High", "title": "Test hit", "description": "Dummy", "artifact_path": "artifacts/x",
        }]
        open(out_json, "w", encoding="utf-8").write(json.dumps(finding))
        return finding

    def fake_evtx(cdir):
        finding = [{
            "id": "EVTX-0001", "source": "evtx", "timestamp": "2026-12-09T09:00:00Z",
            "severity": "Critical", "title": "Log cleared", "description": "1102", "artifact_path": "artifacts/Sec.evtx",
        }]
        open(f"{cdir}/findings/events.json", "w", encoding="utf-8").write(json.dumps(finding))
        return finding

    def fake_load(module_name, func_name):
        if module_name == "modules.yara_scan":
            return fake_yara
        if module_name == "modules.evtx_parser":
            return fake_evtx
        return None

    monkeypatch.setattr(collect, "_load_step", fake_load)
    cfg = {"winpmem": "missing.exe", "kape": "missing.exe", "yara_rules": str(rules), "tool_version": "v0.4"}
    collect.run_pipeline(case_dir, cfg)

    timeline = json.loads((tmp_path / "Case_PIPE2" / "findings" / "timeline.json").read_text(encoding="utf-8"))
    assert [x["id"] for x in timeline] == ["EVTX-0001", "YARA-0001"]
    html = (tmp_path / "Case_PIPE2" / "report" / "report.html").read_text(encoding="utf-8")
    assert "Overall Severity: Critical" in html
    assert verify_manifest(case_dir) == []    

def test_pipeline_runs_persistence_and_memory_yara(tmp_path, monkeypatch):
    # Verify persistence detection and memory YARA scan integrate cleanly into pipeline.
    case_dir = collect.create_case("PIPE3", base=str(tmp_path))
    collect.setup_logger(case_dir)
    (tmp_path / "Case_PIPE3" / "memory" / "memory.raw").write_bytes(b"dummy")
    rules = tmp_path / "dummy.yar"
    rules.write_text("rule Dummy { condition: false }", encoding="utf-8")

    monkeypatch.setattr(collect, "check_environment", lambda _dir: None)

    def fake_yara(rules_file, target, out_json):
        open(out_json, "w", encoding="utf-8").write("[]")
        return []

    def fake_persistence(cdir):
        finding = [{
            "id": "PERS-0001", "source": "registry", "timestamp": "",
            "severity": "High", "title": "Suspicious Run key",
            "description": "TestUpdater", "artifact_path": "HKCU\\Run",
        }]
        open(f"{cdir}/findings/persistence.json", "w", encoding="utf-8").write(json.dumps(finding))
        return finding

    def fake_load(module_name, func_name):
        if module_name == "modules.yara_scan":
            return fake_yara
        if module_name == "modules.persistence":
            return fake_persistence
        return None

    monkeypatch.setattr(collect, "_load_step", fake_load)
    cfg = {"winpmem": "missing.exe", "kape": "missing.exe", "yara_rules": str(rules), "tool_version": "v0.5-dev"}
    collect.run_pipeline(case_dir, cfg)

    assert (tmp_path / "Case_PIPE3" / "findings" / "yara_memory.json").exists()
    html = (tmp_path / "Case_PIPE3" / "report" / "report.html").read_text(encoding="utf-8")
    assert "Suspicious Run key" in html
    assert collect.parse_args(["--case-id", "CLI01"]).case_id == "CLI01"