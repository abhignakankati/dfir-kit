import glob
import json
import logging
import os

VALID_SOURCES = {"yara", "evtx", "registry", "volatile", "sigma", "ioc"}
SEVERITY_MAP = {
    "critical": ("Critical", 4),
    "high": ("High", 3),
    "medium": ("Medium", 2),
    "low": ("Low", 1),
    "informational": ("Informational", 0),
}
REQUIRED_FIELDS = ("id", "source", "timestamp", "severity", "title", "description", "artifact_path")


def validate_finding(item):
    # Validate a finding dict against SPEC.md and return (is_valid, reason).
    if not isinstance(item, dict):
        return False, "Finding must be a JSON object"
    for field in REQUIRED_FIELDS:
        if field not in item:
            return False, f"Missing required field: {field}"
    if not str(item["id"]).strip() or not str(item["title"]).strip():
        return False, "Fields 'id' and 'title' must be non-empty"
    if str(item["source"]).strip().lower() not in VALID_SOURCES:
        return False, f"Invalid source: {item['source']}"
    if str(item["severity"]).strip().lower() not in SEVERITY_MAP:
        return False, f"Invalid severity: {item['severity']}"
    return True, ""


def normalize_finding(item):
    # Return a normalized finding dict preserving optional enrichment metadata.
    sev_label, _ = SEVERITY_MAP[str(item["severity"]).strip().lower()]
    normalized = dict(item)
    normalized.update(
        {
            "id": str(item["id"]).strip(),
            "source": str(item["source"]).strip().lower(),
            "timestamp": "" if item["timestamp"] is None else str(item["timestamp"]).strip(),
            "severity": sev_label,
            "title": str(item["title"]).strip(),
            "description": "" if item["description"] is None else str(item["description"]).strip(),
            "artifact_path": "" if item["artifact_path"] is None else str(item["artifact_path"]).strip(),
        }
    )
    return normalized


def load_findings(case_dir):
    # Load, validate, and normalize all findings/*.json files (excluding timeline.json).
    valid_items = []
    pattern = os.path.join(case_dir, "findings", "*.json")
    for path in sorted(glob.glob(pattern)):
        if os.path.basename(path) == "timeline.json":
            continue
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            logging.warning("Skipping unreadable findings file %s: %s", path, exc)
            continue
        if not isinstance(data, list):
            logging.warning("Skipping %s: expected a JSON array", path)
            continue
        for idx, raw in enumerate(data):
            ok, reason = validate_finding(raw)
            if not ok:
                logging.warning("Skipping invalid finding %s[%d]: %s", path, idx, reason)
                continue
            valid_items.append(normalize_finding(raw))
    seen = {}
    for item in valid_items:
        n = seen.get(item["id"], 0) + 1
        seen[item["id"]] = n
        if n > 1:
            item["id"] = f"{item['id']}-{n}"
    return valid_items


def severity_rank(severity):
    # Return numeric severity weight (Critical=4 .. Low=1, unknown=0).
    _, score = SEVERITY_MAP.get(str(severity or "").strip().lower(), ("", 0))
    return score


def score_severity(findings):
    # Return overall case severity (Critical, High, Medium, Low, or Clean).
    best_score = 0
    best_label = "Clean"
    for item in findings:
        key = str(item.get("severity", "")).strip().lower()
        label, score = SEVERITY_MAP.get(key, ("", 0))
        if score > best_score:
            best_score = score
            best_label = label
    return best_label


def summarize_severities(findings):
    # Return counts per severity level plus overall severity.
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for item in findings:
        key = str(item.get("severity", "")).strip().lower()
        if key in SEVERITY_MAP:
            label, _ = SEVERITY_MAP[key]
            counts[label] += 1
    counts["overall"] = score_severity(findings)
    return counts


def sort_by_severity(findings):
    # Return findings ordered from highest severity to lowest.
    return sorted(findings, key=lambda x: severity_rank(x.get("severity")), reverse=True)