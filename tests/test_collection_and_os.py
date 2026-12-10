import importlib
import json
import logging
import sys
import types

import pytest

import collect
from modules import artifacts, custody, hashing, memory, os_detect, persistence, volatile_data


def _proc_result(returncode=0, stdout="", stderr=""):
    return types.SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def test_resolve_winpmem_autodetects_go_winpmem(tmp_path):
    # Verify resolve_winpmem picks go-winpmem exe when winpmem.exe is absent.
    win_dir = tmp_path / "tools" / "winpmem"
    win_dir.mkdir(parents=True)
    go_exe = win_dir / "go-winpmem_amd64_1.0-rc2_signed.exe"
    go_exe.write_bytes(b"MZ")

    resolved = collect.resolve_winpmem(str(win_dir / "winpmem.exe"))
    assert resolved == str(go_exe)


def test_memory_uses_acquire_and_validates_output(tmp_path, monkeypatch):
    # Verify capture_memory uses 'acquire' and raises on tool error or missing dump.
    seen_cmds = []

    def fake_run_ok(cmd, timeout=3600):
        seen_cmds.append(cmd)
        open(cmd[-1], "wb").write(b"\x00" * 16)
        return _proc_result(0)

    monkeypatch.setattr(memory, "run_tool", fake_run_ok)
    out = memory.capture_memory(str(tmp_path), "go-winpmem_amd64_1.0-rc2_signed.exe")
    assert seen_cmds[0][1] == "acquire"
    assert out.endswith("memory.raw")

    monkeypatch.setattr(memory, "run_tool", lambda cmd, timeout=3600: _proc_result(1, stderr="blocked"))
    with pytest.raises(RuntimeError, match="exited with code 1"):
        memory.capture_memory(str(tmp_path / "fail"), "winpmem.exe")

    monkeypatch.setattr(memory, "run_tool", lambda cmd, timeout=3600: _proc_result(0))
    with pytest.raises(RuntimeError, match="valid memory dump"):
        memory.capture_memory(str(tmp_path / "empty"), "winpmem.exe")


def test_artifacts_validates_exit_code_and_output(tmp_path, monkeypatch):
    # Verify collect_kape raises on tool failure or empty artifacts directory.
    def fake_kape_ok(cmd, timeout=3600):
        dest = cmd[cmd.index("--tdest") + 1]
        open(f"{dest}/Security.evtx", "wb").write(b"ElfFile")
        return _proc_result(0)

    monkeypatch.setattr(artifacts, "run_tool", fake_kape_ok)
    dest = artifacts.collect_kape(str(tmp_path), "kape.exe")
    assert dest.endswith("artifacts")

    monkeypatch.setattr(artifacts, "run_tool", lambda cmd, timeout=3600: None)
    with pytest.raises(RuntimeError, match="timed out"):
        artifacts.collect_kape(str(tmp_path / "t2"), "kape.exe")


def test_volatile_partial_and_total_failure(tmp_path, monkeypatch):
    # Verify collect_volatile writes UTF-8 files on partial success and fails if 0/7 pass.
    def fake_partial(cmd):
        if cmd[0] == "query":
            return None
        return _proc_result(0, stdout="ok — café\n")

    monkeypatch.setattr(volatile_data, "run_tool", fake_partial)
    summary = volatile_data.collect_volatile(str(tmp_path))
    assert summary.startswith("6/7 ok")
    assert "café" in (tmp_path / "volatile" / "processes.txt").read_text(encoding="utf-8")

    monkeypatch.setattr(volatile_data, "run_tool", lambda _cmd: _proc_result(1))
    with pytest.raises(RuntimeError, match="All volatile"):
        volatile_data.collect_volatile(str(tmp_path / "allfail"))


def test_yara_scan_directory_rules_relative_paths_and_logging(tmp_path, monkeypatch, caplog):
    # Verify yara_scan compiles folder rules, logs errors, and stores relative paths.
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "good.yar").write_text("rule Good { condition: true }", encoding="utf-8")
    (rules_dir / "bad.yar").write_text("broken", encoding="utf-8")

    art = tmp_path / "Case_Y1" / "artifacts"
    art.mkdir(parents=True)
    (art / "hit.txt").write_text("x", encoding="utf-8")
    (art / "locked.txt").write_text("y", encoding="utf-8")

    class FakeCompiled:
        def match(self, path, timeout=120):
            if path.endswith("locked.txt"):
                raise PermissionError("AV locked")
            return [types.SimpleNamespace(rule="EICAR_Test_File")]

    fake_yara = types.ModuleType("yara")

    def fake_compile(filepath):
        if filepath.endswith("bad.yar"):
            raise SyntaxError("bad rule")
        return FakeCompiled()

    fake_yara.compile = fake_compile
    monkeypatch.setitem(sys.modules, "yara", fake_yara)
    yara_scan = importlib.import_module("modules.yara_scan")
    yara_scan = importlib.reload(yara_scan)

    out_json = tmp_path / "Case_Y1" / "findings" / "yara.json"
    with caplog.at_level(logging.WARNING):
        findings = yara_scan.scan_folder(str(rules_dir), str(art), str(out_json))

    assert len(findings) == 1
    assert findings[0]["artifact_path"] == "artifacts/hit.txt"
    assert "Skipping YARA rule file" in caplog.text
    assert "YARA scan skipped" in caplog.text
    assert json.loads(out_json.read_text(encoding="utf-8")) == findings


def test_os_detect_admin_and_non_admin(tmp_path, monkeypatch):
    # Verify check_environment stops non-admin and warns on low free space when admin.
    monkeypatch.setattr(os_detect, "is_admin", lambda: False)
    with pytest.raises(PermissionError):
        os_detect.check_environment(str(tmp_path))

    monkeypatch.setattr(os_detect, "is_admin", lambda: True)
    monkeypatch.setattr(os_detect, "get_total_ram_gb", lambda: 8.0)
    os_detect.check_environment(str(tmp_path))


def test_custody_backup_and_hashing_rogue_file(tmp_path):
    # Verify custody backs up corrupt JSON and verify_manifest catches rogue files.
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "custody.json").write_text("{bad", encoding="utf-8")
    custody.log_step(str(tmp_path), "p1", "os", "ok", "ok")
    assert any(p.name.startswith("custody.json.corrupt.") for p in logs.iterdir())

    (tmp_path / "report").mkdir()
    hashing.write_manifest(str(tmp_path))
    (tmp_path / "report" / "report.html").write_text("<html></html>", encoding="utf-8")
    assert hashing.verify_manifest(str(tmp_path)) == []

    (tmp_path / "rogue.txt").write_text("injected", encoding="utf-8")
    assert "rogue.txt" in hashing.verify_manifest(str(tmp_path))


def test_persistence_resolves_select_current():
    # Verify _resolve_services_key reads Select\Current dynamically.
    fake_reg = types.SimpleNamespace(
        open=lambda _k: types.SimpleNamespace(value=lambda _v: types.SimpleNamespace(value=lambda: 2))
    )
    assert persistence._resolve_services_key(fake_reg) == "ControlSet002\\Services"


def test_scan_dir_flag_runs_extra_yara(tmp_path, monkeypatch):
    # Verify --scan-dir runs an extra YARA pass into findings/yara_extra_1.json.
    extra = tmp_path / "TestLab"
    extra.mkdir()
    rules = tmp_path / "eicar.yar"
    rules.write_text("rule Dummy { condition: false }", encoding="utf-8")

    args = collect.parse_args(["--case-id", "SD1", "--scan-dir", str(extra)])
    assert args.scan_dir == [str(extra)]

    case_dir = collect.create_case("SD1", base=str(tmp_path))
    collect.setup_logger(case_dir)
    scanned_targets = []

    def fake_yara(rules_file, target, out_json):
        scanned_targets.append(target)
        open(out_json, "w", encoding="utf-8").write("[]")
        return []

    monkeypatch.setattr(collect, "_load_step", lambda m, f: fake_yara if m == "modules.yara_scan" else None)
    cfg = {"yara_rules": str(rules), "scan_dirs": args.scan_dir}
    collect.run_phase_yara(case_dir, cfg)
    assert str(extra) in scanned_targets
    assert (tmp_path / "Case_SD1" / "findings" / "yara_extra_1.json").exists()
