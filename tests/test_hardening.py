import json

import collect


def test_sanitize_case_id_blocks_path_traversal():
    # Verify path separators and traversal dots are stripped from Case IDs.
    assert collect.sanitize_case_id("../evil/case 1") == "evil_case_1"
    assert collect.sanitize_case_id("...") == ""


def test_create_case_avoids_overwrite(tmp_path):
    # Verify duplicate Case IDs get a timestamp suffix instead of overwriting evidence.
    first = collect.create_case("INC01", base=str(tmp_path))
    second = collect.create_case("INC01", base=str(tmp_path))
    assert first != second
    assert first.endswith("Case_INC01")


def test_no_write_to_host_cwd(tmp_path, monkeypatch):
    # Verify running collect from a simulated host CWD writes zero files into host_dir.
    host_dir = tmp_path / "suspect_c_windows_system32"
    usb_dir = tmp_path / "usb_dfir"
    host_dir.mkdir()
    usb_dir.mkdir()

    monkeypatch.chdir(host_dir)
    monkeypatch.setattr(collect, "APP_DIR", str(usb_dir))
    monkeypatch.setattr(collect, "check_environment", lambda _dir: None)
    monkeypatch.setattr(collect, "_load_step", lambda _m, _f: None)

    case_dir = collect.create_case("HOSTCHK", base=str(usb_dir))
    collect.setup_logger(case_dir)
    cfg = {"winpmem": "missing.exe", "kape": "missing.exe", "yara_rules": "missing.yar", "tool_version": "v0.5"}
    collect.run_pipeline(case_dir, cfg)

    assert list(host_dir.iterdir()) == []
    assert (usb_dir / "Case_HOSTCHK" / "manifest.sha256").exists()
    assert (usb_dir / "Case_HOSTCHK" / "report" / "report.html").exists()


def test_custody_recovers_from_corrupt_json(tmp_path):
    # Verify log_step recovers cleanly if logs/custody.json is corrupted.
    from modules.custody import log_step

    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "custody.json").write_text("{broken json", encoding="utf-8")

    log_step(str(tmp_path), "phase_1", "os_detect", "ok", "recovered")
    data = json.loads((logs / "custody.json").read_text(encoding="utf-8"))
    assert len(data) == 1
    assert data[0]["detail"] == "recovered"