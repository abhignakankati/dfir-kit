import glob
import json
import logging
import os
import platform
import socket
from datetime import datetime, timezone

from jinja2 import Environment, FileSystemLoader

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
DEFAULT_TEMPLATE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates"
)


def compute_overall_severity(findings):
    # Return the highest severity across findings, or Clean if none exist.
    best_score = 0
    best_label = "Clean"
    for item in findings:
        sev = str(item.get("severity", "")).strip()
        score = SEVERITY_RANK.get(sev.lower(), 0)
        if score > best_score:
            best_score = score
            best_label = sev.capitalize()
    return best_label


def _load_findings(case_dir):
    # Load and merge all findings/*.json files except timeline.json.
    items = []
    pattern = os.path.join(case_dir, "findings", "*.json")
    for path in sorted(glob.glob(pattern)):
        if os.path.basename(path) == "timeline.json":
            continue
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                items.extend(data)
        except (OSError, json.JSONDecodeError) as exc:
            logging.warning("Skipping unreadable findings file %s: %s", path, exc)
    return items


def _load_timeline(case_dir, findings):
    # Load findings/timeline.json if present, otherwise sort findings by timestamp.
    tl_path = os.path.join(case_dir, "findings", "timeline.json")
    if os.path.exists(tl_path):
        try:
            with open(tl_path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                return data
        except (OSError, json.JSONDecodeError) as exc:
            logging.warning("Could not read timeline.json: %s", exc)
    return sorted(findings, key=lambda x: x.get("timestamp") or "")


def _load_manifest(case_dir):
    # Read manifest.sha256 entries into a list of {sha256, path} dictionaries.
    manifest_path = os.path.join(case_dir, "manifest.sha256")
    entries = []
    if not os.path.exists(manifest_path):
        return entries
    with open(manifest_path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or " " not in line:
                continue
            digest, rel = line.split(" ", 1)
            entries.append({"sha256": digest, "path": rel})
    return entries


def build_report(
    case_dir,
    case_info,
    findings=None,
    timeline=None,
    manifest_lines=None,
    template_dir=None,
):
    # Render report/report.html from Jinja2 template, findings, timeline, and manifest.
    findings = _load_findings(case_dir) if findings is None else findings
    timeline = _load_timeline(case_dir, findings) if timeline is None else timeline
    manifest_lines = _load_manifest(case_dir) if manifest_lines is None else manifest_lines

    info = dict(case_info or {})
    info.setdefault("case_id", os.path.basename(os.path.abspath(case_dir)))
    info.setdefault("generated_at", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    info.setdefault("hostname", socket.gethostname())
    info.setdefault("os_version", platform.platform())
    info.setdefault("tool_version", "v0.1")
    info.setdefault("overall_severity", compute_overall_severity(findings))

    tpl_dir = template_dir or DEFAULT_TEMPLATE_DIR
    env = Environment(loader=FileSystemLoader(tpl_dir), autoescape=True)
    html = env.get_template("report.html.j2").render(
        case=info,
        findings=findings,
        timeline=timeline,
        manifest=manifest_lines,
    )

    out_dir = os.path.join(case_dir, "report")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "report.html")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    return out_path