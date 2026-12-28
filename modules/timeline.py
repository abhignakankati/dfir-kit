import csv
import json
import os
from datetime import datetime, timezone

from modules.findings import load_findings


def _timeline_sort_key(item):
    # Sort dated ISO timestamps chronologically first, placing undated items last.
    ts = str(item.get("timestamp") or "").strip()
    if not ts:
        return (2, 0.0, "")
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (0, dt.astimezone(timezone.utc).timestamp(), ts)
    except ValueError:
        return (1, 0.0, ts)


def _infer_timestamp_type(item):
    # Distinguish event vs scan vs acquisition timestamps for forensic clarity.
    src = (item.get("source") or "").lower()
    if not item.get("timestamp"):
        return "undated"
    if src in ("evtx", "sigma"):
        return "event_time"
    if src in ("yara", "ioc"):
        return "scan_time"
    return "recorded_time"


def build_timeline(case_dir):
    # Merge all validated findings into findings/timeline.json and findings/timeline.csv sorted by time.
    items = load_findings(case_dir)
    for item in items:
        item.setdefault("timestamp_type", _infer_timestamp_type(item))
    items.sort(key=_timeline_sort_key)

    findings_dir = os.path.join(case_dir, "findings")
    os.makedirs(findings_dir, exist_ok=True)
    out_path = os.path.join(findings_dir, "timeline.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(items, f, indent=2)

    csv_path = os.path.join(findings_dir, "timeline.csv")
    fieldnames = [
        "timestamp",
        "timestamp_type",
        "id",
        "source",
        "severity",
        "confidence",
        "title",
        "description",
        "artifact_path",
        "computer",
        "record_id",
    ]
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for item in items:
            writer.writerow({k: item.get(k, "") for k in fieldnames})
    return items
