import json, os, collect
from modules.hashing import verify_manifest
from modules.findings import load_findings

SYNTHETIC_MARKER = "DFIR_KIT_SYNTHETIC_FIX_MARKER_9911"


def _case(tmp_path):
    cd = collect.create_case("FIX", str(tmp_path))
    collect.setup_logger(cd)
    with open(os.path.join(cd, "artifacts", "a.txt"), "w", encoding="utf-8") as f:
        f.write(SYNTHETIC_MARKER)
    with open(os.path.join(cd, "memory", "m.raw"), "w", encoding="utf-8") as f:
        f.write(SYNTHETIC_MARKER)
    rule_path = tmp_path / "synthetic_test.yar"
    rule_path.write_text(
        'rule Synthetic_Fix_Marker { strings: $m = "DFIR_KIT_SYNTHETIC_FIX_MARKER_9911" condition: $m }',
        encoding="utf-8",
    )
    cfg = dict(collect.CONFIG)
    cfg["yara_rules"] = str(rule_path)
    return cd, cfg


def test_clean_run_verifies_even_with_warnings(tmp_path):
    cd, cfg = _case(tmp_path)
    with open(os.path.join(cd, "findings", "broken.json"), "w", encoding="utf-8") as f:
        json.dump([{"bad": 1}], f)
    collect.run_phase_yara(cd, cfg)
    collect._finalize(cd, cfg)
    assert verify_manifest(cd) == []


def test_finding_ids_unique(tmp_path):
    cd, cfg = _case(tmp_path)
    collect.run_phase_yara(cd, cfg)
    ids = [f["id"] for f in load_findings(cd)]
    assert len(ids) == 2 and len(set(ids)) == 2


def test_report_tamper_detected(tmp_path):
    cd, cfg = _case(tmp_path)
    collect.run_phase_yara(cd, cfg)
    collect._finalize(cd, cfg)
    with open(os.path.join(cd, "report", "report.html"), "a", encoding="utf-8") as f:
        f.write("<!-- edited -->")
    assert "report/report.html" in verify_manifest(cd)


def test_pdf_report_tamper_detected(tmp_path):
    cd, cfg = _case(tmp_path)
    collect.run_phase_yara(cd, cfg)
    collect._finalize(cd, cfg)
    with open(os.path.join(cd, "report", "report.pdf"), "ab") as f:
        f.write(b"%tamper")
    assert "report/report.pdf" in verify_manifest(cd)
