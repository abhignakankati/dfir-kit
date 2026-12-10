import json
import logging
import os
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from Evtx.Evtx import Evtx

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
WATCH = {
    4625: "Failed logon",
    4688: "Process created",
    4720: "User account created",
    7045: "New service installed",
    1102: "Audit log cleared",
}
SEV = {1102: "Critical", 4720: "High", 7045: "High", 4625: "Medium", 4688: "Low"}
MAX_NOISY_PER_ID = 20


def parse_evtx(path):
    # Parse watched Event IDs from a single .evtx file.
    events = []
    with Evtx(path) as log:
        for rec in log.records():
            try:
                root = ET.fromstring(rec.xml())
                eid_node = root.find("e:System/e:EventID", NS)
                time_node = root.find("e:System/e:TimeCreated", NS)
                if eid_node is None or eid_node.text is None:
                    continue
                eid = int(eid_node.text)
                if eid in WATCH:
                    ts = time_node.get("SystemTime") if time_node is not None else ""
                    events.append({"event_id": eid, "time": ts or "", "meaning": WATCH[eid]})
            except Exception:
                continue
    return events


def _parse_iso_utc(ts):
    # Parse an EVTX SystemTime string into a UTC datetime, or return None.
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        return None


def detect_bruteforce(events, artifact_path, start_id=1, threshold=5, window_minutes=10):
    # Flag clusters of >=5 Event ID 4625 within 10 minutes as High brute-force findings.
    failed = []
    for ev in events:
        if ev.get("event_id") == 4625:
            dt = _parse_iso_utc(ev.get("time", ""))
            if dt is not None:
                failed.append((dt, ev.get("time", "")))
    failed.sort(key=lambda item: item[0])

    clusters = []
    window = timedelta(minutes=window_minutes)
    i = 0
    while i < len(failed):
        j = i
        while j < len(failed) and (failed[j][0] - failed[i][0]) <= window:
            j += 1
        count = j - i
        if count >= threshold:
            clusters.append(
                {
                    "id": f"EVTX-{start_id + len(clusters):04d}",
                    "source": "evtx",
                    "timestamp": failed[j - 1][1],
                    "severity": "High",
                    "title": "Possible brute-force attack",
                    "description": f"{count} failed logon events (ID 4625) within {window_minutes} minutes",
                    "artifact_path": artifact_path,
                }
            )
            i = j
        else:
            i += 1
    return clusters


def _append_file_findings(findings, ev_list, rel_path, max_noisy=MAX_NOISY_PER_ID):
    # Convert one EVTX file's events into findings, capping noisy 4688/4625 entries.
    counts = {4625: 0, 4688: 0}
    last_ts = {4625: "", 4688: ""}

    for ev in ev_list:
        eid = ev["event_id"]
        if eid in counts:
            counts[eid] += 1
            last_ts[eid] = ev["time"]
            if counts[eid] > max_noisy:
                continue
        findings.append(
            {
                "id": f"EVTX-{len(findings) + 1:04d}",
                "source": "evtx",
                "timestamp": ev["time"],
                "severity": SEV[eid],
                "title": ev["meaning"],
                "description": f"Event ID {eid}",
                "artifact_path": rel_path,
            }
        )

    for eid, total in counts.items():
        if total > max_noisy:
            findings.append(
                {
                    "id": f"EVTX-{len(findings) + 1:04d}",
                    "source": "evtx",
                    "timestamp": last_ts[eid],
                    "severity": SEV[eid],
                    "title": f"{WATCH[eid]} summary ({total} events)",
                    "description": f"Showing first {max_noisy} of {total} Event ID {eid} records",
                    "artifact_path": rel_path,
                }
            )

    findings.extend(detect_bruteforce(ev_list, rel_path, start_id=len(findings) + 1))


def scan_event_logs(case_dir):
    # Scan all .evtx files under artifacts/ per file and write findings/events.json.
    artifacts_dir = os.path.join(case_dir, "artifacts")
    findings = []

    if os.path.isdir(artifacts_dir):
        for root, dirs, files in os.walk(artifacts_dir):
            dirs.sort()
            for fn in sorted(files):
                if not fn.lower().endswith(".evtx"):
                    continue
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, case_dir).replace("\\", "/")
                try:
                    ev_list = parse_evtx(full)
                except Exception as exc:
                    logging.warning("Skipping unreadable EVTX %s: %s", rel, exc)
                    continue
                _append_file_findings(findings, ev_list, rel)

    findings_dir = os.path.join(case_dir, "findings")
    os.makedirs(findings_dir, exist_ok=True)
    out_path = os.path.join(findings_dir, "events.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)
    return findings
