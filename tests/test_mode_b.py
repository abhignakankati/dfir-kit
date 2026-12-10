import os
import shutil
import subprocess

import pytest

import collect
from modules import evtx_parser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _find_bash():
    # On Windows, prefer Git Bash over the WSL System32\bash.exe stub (which drops env vars).
    if os.name == "nt":
        git_exe = shutil.which("git")
        if git_exe:
            git_bash = os.path.join(os.path.dirname(os.path.dirname(git_exe)), "bin", "bash.exe")
            if os.path.exists(git_bash):
                return git_bash
        prog_bash = r"C:\Program Files\Git\bin\bash.exe"
        if os.path.exists(prog_bash):
            return prog_bash
    return shutil.which("bash")


BASH_BIN = _find_bash()


def _fake_windows(tmp_path):
    # Build a tiny fake Windows disk tree with mixed-case folder names.
    win = tmp_path / "disk" / "Windows" / "System32"
    (win / "WinEvt" / "Logs").mkdir(parents=True)
    (win / "config").mkdir()
    (win / "WinEvt" / "Logs" / "Security.evtx").write_bytes(b"stub")
    (win / "config" / "SYSTEM").write_bytes(b"stub")
    user = tmp_path / "disk" / "Users" / "bob"
    user.mkdir(parents=True)
    (user / "NTUSER.DAT").write_bytes(b"stub")
    return tmp_path / "disk"


@pytest.mark.skipif(BASH_BIN is None, reason="bash not available")
def test_linux_collect_copies_into_kape_layout(tmp_path):
    # Verify linux_collect.sh copies logs/hives into Case_<ID>/artifacts/C/... and builds a report.
    disk = _fake_windows(tmp_path)
    out = tmp_path / "usb"
    out.mkdir()
    env = dict(os.environ, DFIR_SOURCE_DIR=disk.as_posix(), DFIR_OUT=out.as_posix())
    r = subprocess.run(
        [BASH_BIN, "linux_collect.sh", "T 1"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=120,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    case = out / "Case_T_1"
    assert (case / "artifacts/C/Windows/System32/winevt/Logs/Security.evtx").exists()
    assert (case / "artifacts/C/Windows/System32/config/SYSTEM").exists()
    assert (case / "artifacts/C/Users/bob/NTUSER.DAT").exists()
    assert (case / "report" / "report.html").exists()
    assert (case / "manifest.sha256").exists()


@pytest.mark.skipif(BASH_BIN is None, reason="bash not available")
def test_linux_collect_never_writes_to_source(tmp_path):
    # Verify the source disk tree is unchanged after collection (read-only behaviour).
    disk = _fake_windows(tmp_path)
    before = sorted(str(p) for p in disk.rglob("*"))
    usb = tmp_path / "usb"
    usb.mkdir()
    env = dict(os.environ, DFIR_SOURCE_DIR=disk.as_posix(), DFIR_OUT=usb.as_posix())
    r = subprocess.run(
        [BASH_BIN, "linux_collect.sh", "T2"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=120,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(str(p) for p in disk.rglob("*")) == before


def test_mode_b_pipeline_adds_banner_and_findings(tmp_path, monkeypatch):
    # Verify Mode B runs detection on copied files and the report states no RAM capture.
    case = collect.create_case("MB1", base=str(tmp_path))
    collect.setup_logger(case)
    art = os.path.join(case, "artifacts", "C")
    os.makedirs(art)
    open(os.path.join(art, "Security.evtx"), "wb").write(b"stub")
    events = [{"event_id": 4625, "time": f"2026-12-09T10:0{i}:00Z", "meaning": "Failed logon"} for i in range(6)]
    monkeypatch.setattr(evtx_parser, "parse_evtx", lambda _p: events)

    collect.run_pipeline_mode_b(case, {**collect.CONFIG, "yara_rules": str(tmp_path / "missing.yar")})

    html = open(os.path.join(case, "report", "report.html"), encoding="utf-8").read()
    assert "Possible brute-force attack" in html
    assert "Mode B" in html and "No RAM capture" in html
    assert os.path.exists(os.path.join(case, "manifest.sha256"))


def test_mode_b_requires_case_dir():
    # Verify --mode-b without a valid Case folder exits with an error.
    with pytest.raises(SystemExit):
        collect.main(["--mode-b"])