import json

from modules import evtx_parser, persistence, run_tool


def test_run_tool_handles_missing_binary():
    # Verify run_tool returns None instead of raising FileNotFoundError.
    assert run_tool.run_tool(["__nonexistent_dfir_binary__"]) is None


def test_evtx_bruteforce_and_scan_event_logs(tmp_path, monkeypatch):
    # Verify 5+ Event ID 4625 within 10 minutes produces a High brute-force finding.
    sec_evtx = tmp_path / "artifacts" / "Security.evtx"
    sec_evtx.parent.mkdir(parents=True)
    sec_evtx.write_bytes(b"stub")

    sample_events = [
        {"event_id": 4625, "time": f"2026-12-09T10:0{i}:00Z", "meaning": "Failed logon"}
        for i in range(6)
    ] + [
        {"event_id": 1102, "time": "2026-12-09T10:09:00Z", "meaning": "Audit log cleared"},
    ]
    monkeypatch.setattr(evtx_parser, "parse_evtx", lambda _p: sample_events)

    findings = evtx_parser.scan_event_logs(str(tmp_path))
    titles = [f["title"] for f in findings]
    assert "Possible brute-force attack" in titles
    assert "Audit log cleared" in titles
    assert (tmp_path / "findings" / "events.json").exists()


def test_persistence_flags_run_keys_services_and_tasks(tmp_path, monkeypatch):
    # Verify scan_persistence flags Run keys, suspicious services, and non-Microsoft tasks.
    art = tmp_path / "artifacts"
    vol = tmp_path / "volatile"
    art.mkdir()
    vol.mkdir()

    (art / "SOFTWARE").write_bytes(b"stub")
    (art / "SYSTEM").write_bytes(b"stub")
    (vol / "scheduled_tasks.txt").write_text(
        "\n".join([
            "TaskName:                             \\Microsoft\\Windows\\Defrag\\ScheduledDefrag",
            "Task To Run:                          %windir%\\system32\\defrag.exe",
            "",
            "TaskName:                             \\TestTask",
            "Task To Run:                          calc.exe",
        ]),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        persistence,
        "read_run_keys",
        lambda _p, _k: [{"key": "Run", "name": "TestUpdater", "data": "C:\\Windows\\System32\\calc.exe"}],
    )
    monkeypatch.setattr(
        persistence,
        "read_suspicious_services",
        lambda _p: [{"name": "TestSvc", "image": "C:\\Windows\\System32\\calc.exe"}],
    )

    findings = persistence.scan_persistence(str(tmp_path))
    titles = [f["title"] for f in findings]
    assert any("TestUpdater" in t for t in titles)
    assert any("TestSvc" in t for t in titles)
    assert any("TestTask" in t for t in titles)
    assert not any("ScheduledDefrag" in t for t in titles)
    assert json.loads((tmp_path / "findings" / "persistence.json").read_text(encoding="utf-8"))


def test_evtx_caps_noisy_4688_and_tracks_per_file(tmp_path, monkeypatch):
    # Verify noisy 4688 events are capped with a summary and brute force tracks per file.
    sec = tmp_path / "artifacts" / "Security.evtx"
    sec.parent.mkdir(parents=True)
    sec.write_bytes(b"stub")

    noisy_4688 = [
        {"event_id": 4688, "time": "2026-12-09T10:00:00Z", "meaning": "Process created"}
        for _ in range(35)
    ]
    monkeypatch.setattr(evtx_parser, "parse_evtx", lambda _p: noisy_4688)

    findings = evtx_parser.scan_event_logs(str(tmp_path))
    assert len(findings) == evtx_parser.MAX_NOISY_PER_ID + 1
    assert findings[-1]["title"] == "Process created summary (35 events)"