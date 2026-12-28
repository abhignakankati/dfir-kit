import json
import logging
import os
import platform
import socket
import sys
from datetime import datetime, timezone

from jinja2 import Environment, FileSystemLoader

from modules.findings import (
    load_findings,
    score_severity,
    sort_by_severity,
    summarize_severities,
)
from modules.pdf_report import build_pdf_report


def _default_template_dir():
    # Resolve templates/ next to collect.exe when frozen, or project root otherwise.
    if getattr(sys, "frozen", False):
        return os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "templates")
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")


DEFAULT_TEMPLATE_DIR = _default_template_dir()


def compute_overall_severity(findings):
    # Return the highest severity across findings, or Clean if none exist.
    return score_severity(findings)


def build_recommended_actions(findings):
    # Generate prioritized recommended actions tailored to the detected findings.
    if not findings:
        return [
            "No automated triage hits were detected; keep this Case folder and manifest.sha256 for reference.",
            "Monitor the host and consult a forensic specialist if suspicious behavior continues.",
        ]

    actions = [
        "Disconnect the suspected machine from the network (unplug Ethernet / disable Wi-Fi) without wiping or formatting the disk.",
        "Reset passwords for affected user and administrator accounts from a known-clean device.",
    ]
    sources = {f.get("source", "").lower() for f in findings}
    text = " ".join(f"{f.get('title', '')} {f.get('description', '')}".lower() for f in findings)

    if "yara" in sources:
        actions.append("Quarantine or isolate the flagged malware/test files listed in Findings; do not execute them.")
    if "1102" in text or "audit log cleared" in text:
        actions.append("Event ID 1102 (Security log cleared) detected: treat as high-confidence tampering and escalate immediately.")
    if "4625" in text or "brute-force" in text or "failed logon" in text:
        actions.append("Failed logon / brute-force activity detected: review remote access (RDP/SMB) and enforce account lockout/MFA.")
    if "4720" in text or "user account created" in text:
        actions.append("New user account creation detected: audit local administrator and user accounts for unauthorized entries.")
    if "registry" in sources or "7045" in text or "persistence" in text or "scheduled" in text:
        actions.append("Inspect flagged Run keys, services, and scheduled tasks before reconnecting the system.")

    actions.append("Verify evidence integrity with manifest.sha256 before sharing the Case folder with a forensic expert.")
    return actions


def _load_json_list(path, label):
    # Safely read a JSON array from path, returning [] if missing or invalid.
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError) as exc:
        logging.warning("Could not read %s (%s): %s", label, path, exc)
        return []


def _load_timeline(case_dir, findings):
    # Load findings/timeline.json if present, otherwise sort findings by timestamp.
    tl = _load_json_list(os.path.join(case_dir, "findings", "timeline.json"), "timeline.json")
    return tl if tl else sorted(findings, key=lambda x: x.get("timestamp") or "")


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


def _load_json_dict(path, label):
    # Safely read a JSON object from path, returning {} if missing or invalid.
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError) as exc:
        logging.warning("Could not read %s (%s): %s", label, path, exc)
        return {}


def _load_coverage_stats():
    # Read YARA and Sigma validation/coverage reports if available next to project root.
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    yara_rep = _load_json_dict(os.path.join(root, "rule_validation", "validation_report.json"), "yara validation")
    sigma_rep = _load_json_dict(os.path.join(root, "rule_validation", "sigma_validation_report.json"), "sigma validation")
    return {"yara": yara_rep, "sigma": sigma_rep}


def build_report(
    case_dir,
    case_info,
    findings=None,
    timeline=None,
    manifest_lines=None,
    template_dir=None,
):
    # Render report/report.html and report/report.pdf from Jinja2 template and case outputs.
    findings = load_findings(case_dir) if findings is None else findings
    findings = sort_by_severity(findings)
    timeline = _load_timeline(case_dir, findings) if timeline is None else timeline
    manifest_lines = _load_manifest(case_dir) if manifest_lines is None else manifest_lines
    custody = _load_json_list(os.path.join(case_dir, "logs", "custody.json"), "custody.json")
    evtx_channels = _load_json_list(os.path.join(case_dir, "findings", "evtx_channels.json"), "evtx_channels.json")
    correlated = _load_json_dict(os.path.join(case_dir, "findings", "correlated.json"), "correlated.json")
    case_meta = _load_json_dict(os.path.join(case_dir, "logs", "case_meta.json"), "case_meta.json")
    rule_coverage = _load_coverage_stats()
    severity_counts = summarize_severities(findings)
    actions = build_recommended_actions(findings)

    info = dict(case_info or {})
    info.setdefault("case_id", os.path.basename(os.path.abspath(case_dir)))
    info.setdefault("generated_at", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    info.setdefault("hostname", socket.gethostname())
    info.setdefault("os_version", platform.platform())
    info.setdefault("tool_version", "v1.0-dev")
    info.setdefault("overall_severity", severity_counts["overall"])
    info.setdefault("examiner", case_meta.get("examiner", "Unspecified"))
    info.setdefault("device_id", case_meta.get("device_id", ""))

    tpl_dir = template_dir or _default_template_dir()
    env = Environment(loader=FileSystemLoader(tpl_dir), autoescape=True)
    html = env.get_template("report.html.j2").render(
        case=info,
        findings=findings,
        timeline=timeline,
        manifest=manifest_lines,
        custody=custody,
        severity_counts=severity_counts,
        actions=actions,
        evtx_channels=evtx_channels,
        correlated=correlated,
        case_meta=case_meta,
        rule_coverage=rule_coverage,
    )

    out_dir = os.path.join(case_dir, "report")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "report.html")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    build_pdf_report(
        case_dir,
        info,
        findings=findings,
        timeline=timeline,
        manifest_lines=manifest_lines,
        custody=custody,
        severity_counts=severity_counts,
        actions=actions,
        evtx_channels=evtx_channels,
        correlated=correlated,
    )
    return out_path