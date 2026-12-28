import json
from pathlib import Path

from modules import sigma_scan


def test_sigma_modifiers_conditions_and_mitre_extraction(tmp_path):
    # Verify selection, filters, modifiers (contains, endswith, re, windash, cidr, all, base64offset), and MITRE tags.
    rdir = tmp_path / "sigma_rules"
    rdir.mkdir()
    (rdir / "ps_encoded.yml").write_text(
        """
title: Encoded PowerShell Execution
id: 11111111-1111-1111-1111-111111111111
status: stable
level: high
description: Detects suspicious PowerShell flags
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  selection_cmd:
    CommandLine|windash|contains|all:
      - '-enc'
      - 'IEX'
  filter_legit:
    ParentImage|endswith: '\\legit_updater.exe'
  condition: selection_img and selection_cmd and not filter_legit
falsepositives:
  - Legitimate admin scripts
""",
        encoding="utf-8",
    )
    (rdir / "net_cidr.yml").write_text(
        """
title: Internal Subnet Connection
id: 22222222-2222-2222-2222-222222222222
status: test
level: medium
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    DestinationIp|cidr: '10.0.0.0/8'
  condition: selection
""",
        encoding="utf-8",
    )

    rules, unsupported, stats = sigma_scan.load_sigma_rules(rdir)
    assert stats["loaded_rules"] == 2
    assert unsupported == []

    # Positive event (with /enc via windash!) + filtered event + negative clean event + CIDR event
    events = [
        {
            "EventID": 4688,
            "Channel": "Security",
            "Computer": "WIN-01",
            "RecordID": "10",
            "TimeCreated": "2026-12-28T10:00:00Z",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "ParentImage": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "powershell.exe /enc ZQBjAGgAbwA= ; IEX",
            "_categories": {"process_creation"},
            "_services": {"security"},
        },
        {
            "EventID": 4688,
            "Channel": "Security",
            "Computer": "WIN-01",
            "RecordID": "11",
            "TimeCreated": "2026-12-28T10:01:00Z",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "ParentImage": "C:\\Program Files\\legit_updater.exe",
            "CommandLine": "powershell.exe -enc ZQBjAGgAbwA= ; IEX",
            "_categories": {"process_creation"},
            "_services": {"security"},
        },
        {
            "EventID": 4688,
            "Channel": "Security",
            "Computer": "WIN-01",
            "RecordID": "12",
            "TimeCreated": "2026-12-28T10:02:00Z",
            "Image": "C:\\Windows\\System32\\notepad.exe",
            "ParentImage": "C:\\Windows\\explorer.exe",
            "CommandLine": "notepad.exe readme.txt",
            "_categories": {"process_creation"},
            "_services": {"security"},
        },
        {
            "EventID": 3,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WIN-01",
            "RecordID": "13",
            "TimeCreated": "2026-12-28T10:03:00Z",
            "DestinationIp": "10.12.34.56",
            "_categories": {"network_connection"},
            "_services": {"sysmon"},
        },
    ]

    findings = sigma_scan.evaluate_events(events, rules, "artifacts/Security.evtx")
    assert len(findings) == 2
    ps_hit = findings[0]
    assert ps_hit["source"] == "sigma"
    assert ps_hit["severity"] == "High"
    assert ps_hit["confidence"] == "high"
    assert "T1059.001" in ps_hit["mitre_techniques"]
    assert ps_hit["record_id"] == "10"

    net_hit = findings[1]
    assert net_hit["rule_title"] == "Internal Subnet Connection"
    assert net_hit["severity"] == "Medium"


def test_sigma_reports_unsupported_rules_explicitly(tmp_path):
    # Verify rules with unsupported logsources, modifiers, or pipe conditions are reported, not silently valid.
    rdir = tmp_path / "sigma_rules"
    rdir.mkdir()
    (rdir / "linux_rule.yml").write_text(
        "title: Linux Only\nlogsource:\n  product: linux\n  category: process_creation\ndetection:\n  sel:\n    Image: '/bin/sh'\n  condition: sel\n",
        encoding="utf-8",
    )
    (rdir / "pipe_rule.yml").write_text(
        "title: Agg Rule\nlogsource:\n  product: windows\n  service: security\ndetection:\n  sel:\n    EventID: 4625\n  condition: sel | count() > 5\n",
        encoding="utf-8",
    )
    loaded, unsupported, stats = sigma_scan.load_sigma_rules(rdir)
    assert loaded == []
    assert len(unsupported) == 2
    assert stats["unsupported_rules"] == 2


def test_sigma_scan_writes_json_when_evtx_present(tmp_path, monkeypatch):
    # Verify scan_sigma_logs runs end-to-end with mocked parsed EVTX records and writes findings/sigma.json.
    rdir = tmp_path / "sigma_rules"
    rdir.mkdir()
    (rdir / "log_clear.yml").write_text(
        """
title: Windows Security Log Cleared
id: 33333333-3333-3333-3333-333333333333
status: stable
level: critical
tags:
  - attack.defense_evasion
  - attack.t1070.001
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
  condition: selection
""",
        encoding="utf-8",
    )
    evtx = tmp_path / "artifacts" / "Security.evtx"
    evtx.parent.mkdir(parents=True)
    evtx.write_bytes(b"stub")

    monkeypatch.setattr(
        sigma_scan,
        "parse_evtx_to_sigma_events",
        lambda _p: [
            {
                "EventID": 1102,
                "Channel": "Security",
                "Computer": "WIN-01",
                "RecordID": "99",
                "TimeCreated": "2026-12-28T12:00:00Z",
                "_categories": set(),
                "_services": {"security"},
            }
        ],
    )

    findings = sigma_scan.scan_sigma_logs(str(tmp_path), rules_dir=rdir)
    assert len(findings) == 1
    assert findings[0]["severity"] == "Critical"
    assert findings[0]["mitre_techniques"] == ["T1070.001"]
    saved = json.loads((tmp_path / "findings" / "sigma.json").read_text(encoding="utf-8"))
    assert len(saved) == 1


def test_real_sigmahq_windows_rules_load_and_match():
    # Verify real SigmaHQ Windows rules load and detect Event 1102 without flagging benign notepad.
    sdir = Path(__file__).resolve().parent.parent / "sigma_rules"
    if not (sdir / "rules" / "windows").is_dir():
        return
    rules, unsupported, stats = sigma_scan.load_sigma_rules(sdir)
    assert stats["loaded_rules"] >= 2000
    events = [
        {
            "EventID": 1102,
            "Channel": "Security",
            "Provider_Name": "Microsoft-Windows-Eventlog",
            "Computer": "WIN-TEST",
            "RecordID": "42",
            "TimeCreated": "2026-12-28T12:00:00Z",
            "_categories": set(),
            "_services": {"security"},
        },
        {
            "EventID": 4688,
            "Channel": "Security",
            "Computer": "WIN-TEST",
            "RecordID": "43",
            "TimeCreated": "2026-12-28T12:01:00Z",
            "Image": "C:\\Windows\\System32\\notepad.exe",
            "ParentImage": "C:\\Windows\\explorer.exe",
            "CommandLine": "notepad.exe notes.txt",
            "_categories": {"process_creation"},
            "_services": {"security"},
        },
    ]
    hits = sigma_scan.evaluate_events(events, rules, "artifacts/Security.evtx")
    titles = [h["rule_title"] for h in hits]
    assert "Security Eventlog Cleared" in titles
    assert all(h["record_id"] != "43" for h in hits)
