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