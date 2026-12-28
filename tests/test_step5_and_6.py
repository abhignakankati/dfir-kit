import csv
import json
from pathlib import Path

from modules import correlate, evtx_catalog, evtx_parser, ioc_scan, memory, persistence, report, timeline


def test_official_microsoft_event_catalog_and_multi_channel_scan(tmp_path, monkeypatch):
    # Verify official Microsoft Event IDs (incl. Event Viewer screenshot channels/IDs) & evtx_channels.json.
    assert evtx_catalog.lookup_event_definition(10016, "System", "DistributedCOM") is not None
    assert evtx_catalog.lookup_event_definition(7023, "System", "Service Control Manager") is not None
    assert evtx_catalog.lookup_event_definition(1000, "Application", "Application Error") is not None
    assert evtx_catalog.lookup_event_definition(5861, "Microsoft-Windows-WMI-Activity/Operational") is not None
    assert evtx_catalog.lookup_event_definition(5001, "Microsoft-Windows-Windows Defender/Operational") is not None
    assert evtx_catalog.lookup_event_definition(8004, "Microsoft-Windows-AppLocker/EXE and DLL") is not None
    assert evtx_catalog.lookup_event_definition(3033, "Microsoft-Windows-CodeIntegrity/Operational") is not None
    assert evtx_catalog.lookup_event_definition(25, "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon") is not None
    assert evtx_catalog.lookup_event_definition(4, "OpenSSH/Operational")[0].startswith("OpenSSH")

    # Verify parse_evtx_xml_record parses Level, unlisted errors in custom/vendor logs, and official catalog entries.
    dcom_xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><Provider Name="DistributedCOM"/><EventID>10016</EventID><Level>3</Level>'
        '<TimeCreated SystemTime="2026-12-28T16:54:02Z"/><EventRecordID>1</EventRecordID>'
        '<Channel>System</Channel><Computer>ELLIOT_ALDERSON</Computer></System>'
        '<EventData></EventData></Event>'
    )
    unlisted_err_xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><Provider Name="LenovoNowLog"/><EventID>9999</EventID><Level>2</Level>'
        '<TimeCreated SystemTime="2026-12-28T16:55:00Z"/><EventRecordID>2</EventRecordID>'
        '<Channel>LenovoNowLog</Channel><Computer>ELLIOT_ALDERSON</Computer></System>'
        '<EventData><Data Name="Message">Driver check failed</Data></EventData></Event>'
    )
    p1 = evtx_parser.parse_evtx_xml_record(dcom_xml, include_unlisted_errors=True)
    p2 = evtx_parser.parse_evtx_xml_record(unlisted_err_xml, include_unlisted_errors=True)
    assert p1["meaning"].startswith("DistributedCOM")
    assert p2["category"] == "channel_diagnostic" and p2["level"] == 2

    # Multi-channel EVTX files under winevt/Logs/
    logs_dir = tmp_path / "artifacts" / "C" / "Windows" / "System32" / "winevt" / "Logs"
    logs_dir.mkdir(parents=True)
    (logs_dir / "System.evtx").write_bytes(b"stub")
    (logs_dir / "OpenSSH%4Operational.evtx").write_bytes(b"stub")

    monkeypatch.setattr(
        evtx_parser,
        "parse_evtx",
        lambda path: [p1] if path.endswith("System.evtx") else [p2],
    )
    evtx_parser.scan_event_logs(str(tmp_path))
    channels = json.loads((tmp_path / "findings" / "evtx_channels.json").read_text(encoding="utf-8"))
    assert len(channels) == 2
    assert any("OpenSSH" in c["channel"] for c in channels)


def test_persistence_task_xml_startup_ps_history_and_prefetch(tmp_path):
    # Verify offline Task XMLs, Startup folder items, PowerShell history, and Prefetch artifacts.
    art = tmp_path / "artifacts" / "C"
    tasks_dir = art / "Windows" / "System32" / "Tasks"
    tasks_dir.mkdir(parents=True)
    (tasks_dir / "EvilTask").write_text(
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
        '<Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals>'
        '<Actions><Exec><Command>powershell.exe</Command><Arguments>-enc AAAA</Arguments></Exec></Actions>'
        '</Task>',
        encoding="utf-8",
    )

    startup = art / "Users" / "bob" / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    startup.mkdir(parents=True)
    (startup / "beacon.bat").write_text("@echo off\n", encoding="utf-8")

    ps_dir = art / "Users" / "bob" / "AppData" / "Roaming" / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine"
    ps_dir.mkdir(parents=True)
    (ps_dir / "ConsoleHost_history.txt").write_text("dir\npowershell -EncodedCommand ZQBjAGgAbwA=\n", encoding="utf-8")

    pf_dir = art / "Windows" / "Prefetch"
    pf_dir.mkdir(parents=True)
    (pf_dir / "POWERSHELL.EXE-1234ABCD.pf").write_bytes(b"SCCA")

    findings = persistence.scan_persistence(str(tmp_path))
    titles = [f["title"] for f in findings]
    assert any("Scheduled task XML flagged: \\EvilTask" in t for t in titles)
    assert any("Startup folder item: beacon.bat" in t for t in titles)
    assert any("Suspicious PowerShell history command" in t for t in titles)
    assert any("Prefetch execution artifact: POWERSHELL.EXE-1234ABCD.pf" in t for t in titles)


def test_ioc_matcher_memory_fallback_correlation_timeline_csv_and_reports(tmp_path):
    # Verify offline IOC matching, Volatility fallback, correlation, timeline.csv, and enriched HTML/PDF.
    case = tmp_path / "Case_FULL"
    (case / "artifacts").mkdir(parents=True)
    (case / "volatile").mkdir()
    (case / "findings").mkdir()
    (case / "memory").mkdir()
    (case / "logs").mkdir()

    evil_file = case / "artifacts" / "dropper.exe"
    evil_file.write_bytes(b"MZ_FAKE_DROPPER_FOR_IOC_TEST")
    import hashlib
    evil_hash = hashlib.sha256(evil_file.read_bytes()).hexdigest()

    (case / "volatile" / "connections.txt").write_text("TCP 192.168.1.5:49152 198.51.100.42:443 ESTABLISHED\n", encoding="utf-8")

    ioc_dir = tmp_path / "iocs"
    ioc_dir.mkdir()
    (ioc_dir / "feed.json").write_text(
        json.dumps([
            {"type": "sha256", "value": evil_hash, "source": "local_intel", "confidence": "high"},
            {"type": "ip", "value": "198.51.100.42", "source": "local_c2_ips", "confidence": "high"},
            {"type": "ip", "value": "203.0.113.99", "source": "expired_feed", "expiry": "2020-01-01T00:00:00Z"},
        ]),
        encoding="utf-8",
    )

    ioc_hits = ioc_scan.scan_iocs(str(case), ioc_dir=ioc_dir)
    assert len(ioc_hits) == 2

    # Memory Volatility hook gracefully reports unavailable without faking analysis.
    (case / "memory" / "memory.raw").write_bytes(b"\x00" * 16)
    mem_status = memory.analyze_memory_dump(str(case), vol_path="__nonexistent_vol_bin__")
    assert mem_status["dump_present"] is True

    # Add an EVTX + Registry pair for TestSvc to verify cross-source correlation & ATT&CK mapping.
    (case / "findings" / "events.json").write_text(
        json.dumps([{
            "id": "EVTX-0001", "source": "evtx", "timestamp": "2026-12-28T10:00:00Z",
            "severity": "High", "confidence": "high", "title": "New service installed: TestSvc",
            "description": "Event ID 7045", "artifact_path": "artifacts/System.evtx", "event_id": 7045,
        }]),
        encoding="utf-8",
    )
    (case / "findings" / "persistence.json").write_text(
        json.dumps([{
            "id": "PERS-0001", "source": "registry", "timestamp": "",
            "severity": "High", "confidence": "high", "title": "Suspicious service: TestSvc",
            "description": "ImagePath: calc.exe", "artifact_path": "artifacts/SYSTEM",
        }]),
        encoding="utf-8",
    )
    (case / "findings" / "evtx_channels.json").write_text(
        json.dumps([{"channel": "System", "status": "ok", "total_records": 100, "catalog_hits": 1, "level_counts": {"Critical": 0, "Error": 1, "Warning": 5}}]),
        encoding="utf-8",
    )

    tl = timeline.build_timeline(str(case))
    assert len(tl) == 4
    csv_path = case / "findings" / "timeline.csv"
    assert csv_path.exists()
    with csv_path.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 4

    corr = correlate.build_correlations(str(case))
    assert any(g["status"] == "corroborated_incident" and g["correlation_key"] == "service:testsvc" for g in corr["groups"])
    assert any(a["technique_id"] == "T1543.003" for a in corr["attack_summary"])

    html_path = report.build_report(str(case), {"case_id": "FULL_01", "examiner": "Analyst1"})
    html = Path(html_path).read_text(encoding="utf-8")
    assert "Correlated Activity" in html
    assert "T1543.003" in html
    assert "EVTX Log Channels Scanned" in html
    assert (case / "report" / "report.pdf").exists()
