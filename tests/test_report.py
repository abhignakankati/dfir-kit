import json

from modules.hashing import write_manifest
from modules.report import build_report, compute_overall_severity


def test_compute_overall_severity():
    # Verify highest severity wins and empty list returns Clean.
    assert compute_overall_severity([]) == "Clean"
    assert compute_overall_severity([{"severity": "Low"}, {"severity": "High"}]) == "High"
    assert compute_overall_severity([{"severity": "Medium"}, {"severity": "Critical"}]) == "Critical"


def test_build_report_from_case_dir(tmp_path):
    # Verify build_report loads findings and manifest.sha256 and writes report.html.
    findings_dir = tmp_path / "findings"
    logs_dir = tmp_path / "logs"
    findings_dir.mkdir()
    logs_dir.mkdir()

    (logs_dir / "collection.log").write_text("started\n", encoding="utf-8")
    (findings_dir / "yara.json").write_text(
        json.dumps(
            [
                {
                    "id": "YARA-0001",
                    "source": "yara",
                    "timestamp": "2026-12-09T10:00:00Z",
                    "severity": "High",
                    "title": "EICAR detected",
                    "description": "Matched <script>alert(1)</script>",
                    "artifact_path": "artifacts/eicar.txt",
                }
            ]
        ),
        encoding="utf-8",
    )
    write_manifest(str(tmp_path))

    out = build_report(str(tmp_path), {"case_id": "RPT_01", "tool_version": "v0.2"})
    html = open(out, encoding="utf-8").read()

    assert "RPT_01" in html
    assert "Overall Severity: High" in html
    assert "EICAR detected" in html
    assert "logs/collection.log" in html
    assert "<script>alert(1)</script>" not in html  # verify autoescape works

from modules.report import build_recommended_actions


def test_recommended_actions_tailored():
    # Verify actions adapt to YARA, Event 1102, and Clean cases.
    assert "No automated triage hits" in build_recommended_actions([])[0]
    actions = build_recommended_actions([
        {"source": "yara", "title": "EICAR", "description": ""},
        {"source": "evtx", "title": "Audit log cleared", "description": "Event ID 1102"},
    ])
    joined = " ".join(actions)
    assert "Quarantine" in joined
    assert "1102" in joined


def test_report_includes_custody_and_counts(tmp_path):
    # Verify custody.json and severity breakdown pills appear in report.html.
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "custody.json").write_text(
        json.dumps([{"time": "2026-12-09T10:00:00Z", "step": "phase_1_identify", "tool": "os_detect", "status": "ok", "detail": "Admin"}]),
        encoding="utf-8",
    )
    out = build_report(str(tmp_path), {"case_id": "CUST_01"})
    html = open(out, encoding="utf-8").read()
    assert "Chain of Custody Log (1)" in html
    assert "phase_1_identify" in html
    assert "Overall Severity: Clean" in html

def test_recommended_actions_bruteforce_user_and_persistence():
    # Verify brute-force (4625), new user (4720), and persistence findings trigger specific actions.
    actions = build_recommended_actions([
        {"source": "evtx", "title": "Possible brute-force attack", "description": "Event ID 4625"},
        {"source": "evtx", "title": "User account created", "description": "Event ID 4720"},
        {"source": "registry", "title": "Run key persistence", "description": "TestUpdater"},
    ])
    joined = " ".join(actions)
    assert "4625" in joined or "brute-force" in joined.lower()
    assert "4720" in joined or "account" in joined.lower()
    assert "Run keys" in joined


def test_build_report_explicit_arguments(tmp_path):
    # Verify Stage D2 5-argument call style renders explicit findings, timeline, and manifest lines.
    findings = [{
        "id": "EVTX-0009", "source": "evtx", "timestamp": "2026-12-09T11:00:00Z",
        "severity": "Medium", "title": "Failed logon", "description": "4625", "artifact_path": "artifacts/Sec.evtx",
    }]
    manifest_lines = ["0123456789abcdef logs/collection.log"]
    out = build_report(
        str(tmp_path),
        {"case_id": "EXPLICIT_01", "tool_version": "v0.5"},
        findings=findings,
        timeline=findings,
        manifest_lines=manifest_lines,
    )
    html = open(out, encoding="utf-8").read()
    assert "EXPLICIT_01" in html
    assert "Overall Severity: Medium" in html
    assert "0123456789abcdef" in html    