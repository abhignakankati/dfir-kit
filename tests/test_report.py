import json
import re
import zlib

from modules.hashing import write_manifest
from modules.pdf_report import build_pdf_report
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


def _extract_pdf_text(pdf_bytes):
    # Decompress FlateDecode streams in our generated PDF for content assertions.
    chunks = []
    for match in re.finditer(rb"stream\n(.*?)\nendstream", pdf_bytes, flags=re.DOTALL):
        chunks.append(zlib.decompress(match.group(1)).decode("cp1252", errors="replace"))
    return "\n".join(chunks)


def test_build_report_creates_valid_pdf_with_findings(tmp_path):
    # Verify build_report also generates a valid, searchable multi-section report/report.pdf.
    findings_dir = tmp_path / "findings"
    logs_dir = tmp_path / "logs"
    findings_dir.mkdir()
    logs_dir.mkdir()

    (logs_dir / "custody.json").write_text(
        json.dumps([
            {
                "time": "2026-12-28T10:00:00Z",
                "step": "phase_1_identify",
                "tool": "os_detect",
                "status": "ok",
                "detail": "Admin verified",
            }
        ]),
        encoding="utf-8",
    )
    (findings_dir / "events.json").write_text(
        json.dumps([
            {
                "id": "EVTX-0001",
                "source": "evtx",
                "timestamp": "2026-12-28T10:01:00Z",
                "severity": "Critical",
                "title": "Audit log cleared (Event 1102)",
                "description": "Security log cleared via wevtutil.exe (test \\ slashes)",
                "artifact_path": "artifacts/C/Windows/System32/winevt/Logs/Security.evtx",
            }
        ]),
        encoding="utf-8",
    )
    write_manifest(str(tmp_path))

    html_path = build_report(
        str(tmp_path),
        {"case_id": "PDF_01", "tool_version": "v0.9", "mode_note": "Mode B offline disk"},
    )
    pdf_path = tmp_path / "report" / "report.pdf"
    assert html_path.endswith("report.html")
    assert pdf_path.exists()

    raw = pdf_path.read_bytes()
    assert raw.startswith(b"%PDF-1.4")
    assert raw.rstrip().endswith(b"%%EOF")
    assert b"xref" in raw

    text = _extract_pdf_text(raw)
    assert "PDF_01" in text
    assert "OVERALL SEVERITY: CRITICAL" in text
    assert "Audit log cleared" in text
    assert "Mode B offline disk" in text
    assert "Admin verified" in text
    assert "Page 1 of " in text


def test_pdf_report_paginates_long_findings_and_handles_unicode(tmp_path):
    # Verify build_pdf_report paginates cleanly across multiple pages and handles Unicode/parens.
    many_findings = [
        {
            "id": f"EVTX-{i:04d}",
            "source": "evtx",
            "timestamp": f"2026-12-28T10:{i % 60:02d}:00Z",
            "severity": "High" if i % 2 == 0 else "Medium",
            "title": f"Finding #{i} — café (test)",
            "description": f"Path C:\\Users\\test\\file_{i}.exe with long detail " + ("x" * 60),
            "artifact_path": f"artifacts/C/Windows/System32/item_{i}.evtx",
        }
        for i in range(1, 35)
    ]
    pdf_path = build_pdf_report(
        str(tmp_path),
        {"case_id": "MULTI_01", "generated_at": "2026-12-28T11:00:00Z", "overall_severity": "High"},
        findings=many_findings,
        timeline=many_findings,
        manifest_lines=[{"path": "logs/collection.log", "sha256": "a" * 64}],
        custody=[],
        severity_counts={"Critical": 0, "High": 17, "Medium": 17, "Low": 0},
        actions=["Disconnect host from network."],
    )
    raw = open(pdf_path, "rb").read()
    assert b"/Count 1 " not in raw
    text = _extract_pdf_text(raw)
    assert "Page 2 of " in text
    assert "Finding #34" in text
    assert "Disconnect host from network." in text