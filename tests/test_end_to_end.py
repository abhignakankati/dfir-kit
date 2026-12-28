import json

import collect
from modules.hashing import main as hash_cli


def test_full_six_attack_pipeline_and_tamper_detection(tmp_path, monkeypatch):
    # Simulate all 6 Part-6 attacks through collect, timeline, report, and tamper check.
    case_dir = collect.create_case("INFECTED_E2E", base=str(tmp_path))
    collect.setup_logger(case_dir)
    rules = tmp_path / "eicar.yar"
    rules.write_text("rule Test { condition: false }", encoding="utf-8")

    monkeypatch.setattr(collect, "check_environment", lambda _dir: None)

    def fake_yara(rules_file, target, out_json):
        items = [{
            "id": "YARA-0001", "source": "yara", "timestamp": "",
            "severity": "High", "title": "EICAR test file detected",
            "description": "Matched EICAR_Test_File", "artifact_path": "artifacts/eicar.txt",
        }]
        open(out_json, "w", encoding="utf-8").write(json.dumps(items))
        return items

    def fake_evtx(cdir):
        items = [
            {
                "id": "EVTX-0001", "source": "evtx", "timestamp": "2026-12-09T10:01:00Z",
                "severity": "High", "title": "Possible brute-force attack",
                "description": "5+ Event ID 4625 within 10 minutes", "artifact_path": "artifacts/Security.evtx",
            },
            {
                "id": "EVTX-0002", "source": "evtx", "timestamp": "2026-12-09T10:02:00Z",
                "severity": "High", "title": "New service installed",
                "description": "Event ID 7045 (TestSvc)", "artifact_path": "artifacts/System.evtx",
            },
            {
                "id": "EVTX-0003", "source": "evtx", "timestamp": "2026-12-09T10:05:00Z",
                "severity": "Critical", "title": "Audit log cleared",
                "description": "Event ID 1102", "artifact_path": "artifacts/Security.evtx",
            },
        ]
        open(f"{cdir}/findings/events.json", "w", encoding="utf-8").write(json.dumps(items))
        return items

    def fake_persistence(cdir):
        items = [
            {
                "id": "PERS-0001", "source": "registry", "timestamp": "",
                "severity": "High", "title": "Suspicious Run key: TestUpdater",
                "description": "HKCU Run calc.exe", "artifact_path": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            },
            {
                "id": "PERS-0002", "source": "volatile", "timestamp": "",
                "severity": "Medium", "title": "Suspicious scheduled task: TestTask",
                "description": "Daily calc.exe", "artifact_path": "volatile/scheduled_tasks.txt",
            },
        ]
        open(f"{cdir}/findings/persistence.json", "w", encoding="utf-8").write(json.dumps(items))
        return items

    def fake_load(module_name, func_name):
        return {
            "modules.yara_scan": fake_yara,
            "modules.evtx_parser": fake_evtx,
            "modules.persistence": fake_persistence,
        }.get(module_name)

    monkeypatch.setattr(collect, "_load_step", fake_load)
    cfg = {"winpmem": "missing.exe", "kape": "missing.exe", "yara_rules": str(rules), "tool_version": "v0.5"}
    collect.run_pipeline(case_dir, cfg)

    html = (tmp_path / "Case_INFECTED_E2E" / "report" / "report.html").read_text(encoding="utf-8")
    for expected in (
        "Overall Severity: Critical",
        "EICAR test file detected",
        "Possible brute-force attack",
        "New service installed",
        "Audit log cleared",
        "Suspicious Run key: TestUpdater",
        "Suspicious scheduled task: TestTask",
        "Event ID 1102",
    ):
        assert expected in html

    # Verify manifest passes, then flip 1 byte and verify tampering is caught.
    assert hash_cli([case_dir]) == 0
    assert (tmp_path / "Case_INFECTED_E2E" / "report" / "report.pdf").exists()
    log_file = tmp_path / "Case_INFECTED_E2E" / "logs" / "collection.log"
    log_file.write_text(log_file.read_text(encoding="utf-8") + "X", encoding="utf-8")
    assert hash_cli([case_dir]) == 1