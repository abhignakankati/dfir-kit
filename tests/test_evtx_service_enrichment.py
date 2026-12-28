import json

from modules import evtx_parser


def _event_xml(eid, provider, channel, record_id, computer, ts, data_items, user_sid="S-1-5-18"):
    data_xml = "\n".join(f'    <Data Name="{k}">{v}</Data>' for k, v in data_items.items())
    return (
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        f'  <System>\n'
        f'    <Provider Name="{provider}" />\n'
        f'    <EventID>{eid}</EventID>\n'
        f'    <TimeCreated SystemTime="{ts}" />\n'
        f'    <EventRecordID>{record_id}</EventRecordID>\n'
        f'    <Channel>{channel}</Channel>\n'
        f'    <Computer>{computer}</Computer>\n'
        f'    <Security UserID="{user_sid}" />\n'
        f'  </System>\n'
        f'  <EventData>\n{data_xml}\n  </EventData>\n'
        f'</Event>'
    )


def test_7045_routine_vs_unquoted_vs_suspicious_and_missing_fields(tmp_path, monkeypatch):
    # Verify Event 7045 differentiates routine, unquoted-space, suspicious, and missing-field installs.
    routine_xml = _event_xml(
        7045, "Service Control Manager", "System", "101", "WIN-01", "2026-12-28T10:00:00.123456Z",
        {
            "ServiceName": "LegitSvc",
            "ImagePath": '"C:\\Program Files\\Legit\\svc.exe" -k netsvcs',
            "ServiceType": "user mode service",
            "StartType": "demand start",
            "AccountName": "NT AUTHORITY\\LocalService",
        },
    )
    unquoted_xml = _event_xml(
        7045, "Service Control Manager", "System", "102", "WIN-01", "2026-12-28T10:01:00Z",
        {
            "ServiceName": "VendorSvc",
            "ImagePath": "C:\\Program Files\\Vendor App\\agent.exe --daemon",
            "ServiceType": "user mode service",
            "StartType": "auto start",
            "AccountName": "LocalSystem",
        },
    )
    susp_xml = _event_xml(
        7045, "Service Control Manager", "System", "103", "WIN-01", "2026-12-28T10:02:00Z",
        {
            "ServiceName": "EvilUpdate",
            "ImagePath": "cmd.exe /c powershell -enc SQBFAFgA &amp; C:\\Users\\Public\\payload.exe",
            "ServiceType": "user mode service",
            "StartType": "auto start",
            "AccountName": "LocalSystem",
        },
    )
    missing_xml = _event_xml(
        7045, "Service Control Manager", "System", "104", "WIN-01", "2026-12-28T10:03:00Z",
        {"ServiceName": "PartialSvc"},
    )

    events = [
        evtx_parser.parse_evtx_xml_record(x)
        for x in (routine_xml, unquoted_xml, susp_xml, missing_xml)
    ]

    sys_evtx = tmp_path / "artifacts" / "System.evtx"
    sys_evtx.parent.mkdir(parents=True)
    sys_evtx.write_bytes(b"stub")
    monkeypatch.setattr(evtx_parser, "parse_evtx", lambda _p: events)

    findings = evtx_parser.scan_event_logs(str(tmp_path))
    by_title = {f["title"]: f for f in findings}

    r_f = by_title["New service installed: LegitSvc"]
    assert r_f["severity"] == "Low"
    assert r_f["classification"] == "service_installation_observation"
    assert r_f["service_details"]["executable_path"] == "C:\\Program Files\\Legit\\svc.exe"
    assert r_f["service_details"]["arguments"] == "-k netsvcs"
    assert r_f["service_details"]["unquoted_path_with_spaces"] is False

    u_f = by_title["New service installed: VendorSvc"]
    assert u_f["severity"] == "Medium"
    assert u_f["service_details"]["unquoted_path_with_spaces"] is True

    s_f = by_title["New service installed: EvilUpdate"]
    assert s_f["severity"] == "Critical"
    assert s_f["confidence"] == "high"
    assert s_f["provider"] == "Service Control Manager"
    assert s_f["channel"] == "System"
    assert s_f["record_id"] == "103"

    m_f = by_title["New service installed: PartialSvc"]
    assert m_f["service_details"]["raw_image_path"] is None
    assert m_f["service_details"]["service_account"] is None
    assert "Unavailable" in m_f["description"]


def test_4697_security_service_install_and_other_events(tmp_path, monkeypatch):
    # Verify Event 4697 field mapping, PowerShell 4104 filtering, 4732 admin group, and malformed XML safety.
    xml_4697 = _event_xml(
        4697, "Microsoft-Windows-Security-Auditing", "Security", "501", "WIN-02", "2026-12-28T11:00:00Z",
        {
            "SubjectUserName": "attacker",
            "SubjectDomainName": "CORP",
            "ServiceName": "BadTempSvc",
            "ServiceFileName": "C:\\Temp\\dropper.exe -silent",
            "ServiceType": "0x10",
            "ServiceStartType": "2",
            "ServiceAccount": "LocalSystem",
        },
    )
    xml_ps_benign = _event_xml(
        4104, "Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational", "502", "WIN-02",
        "2026-12-28T11:01:00Z", {"ScriptBlockText": "Get-Date"},
    )
    xml_ps_bad = _event_xml(
        4104, "Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational", "503", "WIN-02",
        "2026-12-28T11:02:00Z", {"ScriptBlockText": "powershell -EncodedCommand ZQBjAGgAbwA="},
    )
    xml_4732 = _event_xml(
        4732, "Microsoft-Windows-Security-Auditing", "Security", "504", "WIN-02",
        "2026-12-28T11:03:00Z", {"TargetUserName": "Administrators", "MemberName": "TestAttacker"},
    )

    parsed = [evtx_parser.parse_evtx_xml_record(x) for x in (xml_4697, xml_ps_benign, xml_ps_bad, xml_4732)]
    sec_evtx = tmp_path / "artifacts" / "Security.evtx"
    sec_evtx.parent.mkdir(parents=True)
    sec_evtx.write_bytes(b"stub")
    monkeypatch.setattr(evtx_parser, "parse_evtx", lambda _p: parsed)

    findings = evtx_parser.scan_event_logs(str(tmp_path))
    assert len(findings) == 3  # benign 4104 filtered out
    svc = findings[0]
    assert svc["event_id"] == 4697
    assert svc["severity"] == "High"
    assert svc["service_details"]["installing_account"] == "CORP\\attacker"
    assert svc["service_details"]["executable_path"] == "C:\\Temp\\dropper.exe"
    assert svc["service_details"]["arguments"] == "-silent"

    assert findings[1]["event_id"] == 4104 and findings[1]["severity"] == "High"
    assert findings[2]["event_id"] == 4732 and findings[2]["severity"] == "High"

    # Malformed XML record raises ValueError/ParseError when called directly; parse_evtx skips it cleanly.
    assert evtx_parser.parse_evtx_xml_record("<Event><System></System></Event>") is None
