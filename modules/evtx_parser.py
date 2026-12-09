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


def scan_event_logs(case_dir):
    # Scan all .evtx files under artifacts/ and write findings/events.json.
    artifacts_dir = os.path.join(case_dir, "artifacts")
    findings = []
    all_events = []
    last_sec_path = ""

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
                if "security" in fn.lower():
                    last_sec_path = rel
                for ev in ev_list:
                    all_events.append(ev)
                    findings.append(
                        {
                            "id": f"EVTX-{len(findings) + 1:04d}",
                            "source": "evtx",
                            "timestamp": ev["time"],
                            "severity": SEV[ev["event_id"]],
                            "title": ev["meaning"],
                            "description": f"Event ID {ev['event_id']}",
                            "artifact_path": rel,
                        }
                    )

    findings.extend(
        detect_bruteforce(
            all_events,
            last_sec_path or "artifacts/Security.evtx",
            start_id=len(findings) + 1,
        )
    )

    findings_dir = os.path.join(case_dir, "findings")
    os.makedirs(findings_dir, exist_ok=True)
    out_path = os.path.join(findings_dir, "events.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)
    return findings