import json, os, collect
from modules.hashing import verify_manifest
from modules.findings import load_findings

EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'


def _case(tmp_path):
    cd = collect.create_case("FIX", str(tmp_path))
    collect.setup_logger(cd)
    (open(os.path.join(cd, "artifacts", "a.txt"), "w")).write(EICAR)
    (open(os.path.join(cd, "memory", "m.raw"), "w")).write(EICAR)
    return cd


def test_clean_run_verifies_even_with_warnings(tmp_path):
    cd = _case(tmp_path)
    json.dump([{"bad": 1}], open(os.path.join(cd, "findings", "broken.json"), "w"))
    cfg = dict(collect.CONFIG)
    collect.run_phase_yara(cd, cfg)
    collect._finalize(cd, cfg)
    assert verify_manifest(cd) == []


def test_finding_ids_unique(tmp_path):
    cd = _case(tmp_path)
    cfg = dict(collect.CONFIG)
    collect.run_phase_yara(cd, cfg)
    ids = [f["id"] for f in load_findings(cd)]
    assert len(ids) == 2 and len(set(ids)) == 2


def test_report_tamper_detected(tmp_path):
    cd = _case(tmp_path)
    cfg = dict(collect.CONFIG)
    collect.run_phase_yara(cd, cfg)
    collect._finalize(cd, cfg)
    with open(os.path.join(cd, "report", "report.html"), "a") as f:
        f.write("<!-- edited -->")
    assert "report/report.html" in verify_manifest(cd)


def test_pdf_report_tamper_detected(tmp_path):
    cd = _case(tmp_path)
    cfg = dict(collect.CONFIG)
    collect.run_phase_yara(cd, cfg)
    collect._finalize(cd, cfg)
    with open(os.path.join(cd, "report", "report.pdf"), "ab") as f:
        f.write(b"%tamper")
    assert "report/report.pdf" in verify_manifest(cd)
