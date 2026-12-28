import json
import os
import re

from modules.findings import load_findings, severity_rank

ATTACK_CATALOG = {
    "T1059.001": ("PowerShell", "Execution"),
    "T1053.005": ("Scheduled Task", "Persistence"),
    "T1070.001": ("Clear Windows Event Logs", "Defense Evasion"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1136.001": ("Local Account", "Persistence"),
    "T1543.003": ("Windows Service", "Persistence"),
    "T1546.003": ("Windows Management Instrumentation Event Subscription", "Persistence"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "Persistence"),
    "T1562.001": ("Disable or Modify Tools", "Defense Evasion"),
}


def _infer_attack_mappings(finding):
    # Extract declared ATT&CK tags and infer documented mappings from EVTX/persistence evidence.
    mappings = []
    seen = set()
    for tid in finding.get("mitre_techniques") or []:
        tid_u = str(tid).upper()
        name, tactic = ATTACK_CATALOG.get(tid_u, (tid_u, "Rule-Declared"))
        if tid_u not in seen:
            seen.add(tid_u)
            mappings.append({"technique_id": tid_u, "name": name, "tactic": tactic, "mapping_basis": "declared", "rationale": finding.get("title", "")})

    src = (finding.get("source") or "").lower()
    eid = finding.get("event_id")
    title_l = (finding.get("title") or "").lower()

    inferred = []
    if src == "evtx":
        if eid in (1102, 104) or "audit log cleared" in title_l:
            inferred.append(("T1070.001", "Windows audit/event log cleared event"))
        elif eid in (7045, 4697) or "service installed" in title_l:
            inferred.append(("T1543.003", f"Service installation Event ID {eid or '7045/4697'}"))
        elif eid == 4720 or "user account created" in title_l:
            inferred.append(("T1136.001", "Local user account creation Event ID 4720"))
        elif eid in (4698, 4702, 106, 140):
            inferred.append(("T1053.005", f"Scheduled task creation/update Event ID {eid}"))
        elif eid == 4104:
            inferred.append(("T1059.001", "Suspicious PowerShell ScriptBlock Event ID 4104"))
        elif eid in (5001, 5010, 5012, 4719, 5025):
            inferred.append(("T1562.001", f"Security control/audit policy disabled Event ID {eid}"))
        elif eid in (5859, 5861):
            inferred.append(("T1546.003", f"WMI event filter/consumer Event ID {eid}"))
        elif "brute-force" in title_l:
            inferred.append(("T1110", "Clustered Event ID 4625 failed logons"))
    elif src in ("registry", "volatile"):
        if "run key" in title_l or "startup folder" in title_l:
            inferred.append(("T1547.001", "Autostart Run key or Startup folder item"))
        elif "service" in title_l:
            inferred.append(("T1543.003", "Suspicious Windows service registry configuration"))
        elif "task" in title_l:
            inferred.append(("T1053.005", "Flagged Windows scheduled task"))
        elif "powershell history" in title_l:
            inferred.append(("T1059.001", "Suspicious command in PowerShell history"))

    for tid, why in inferred:
        if tid not in seen:
            seen.add(tid)
            name, tactic = ATTACK_CATALOG.get(tid, (tid, "Inferred"))
            mappings.append({"technique_id": tid, "name": name, "tactic": tactic, "mapping_basis": "inferred", "rationale": why})
    return mappings


def _correlation_keys(finding):
    # Extract entity keys (service, task, file path, sha256, user) for cross-source grouping.
    keys = []
    sha = finding.get("sha256")
    if sha:
        keys.append(f"sha256:{sha}")

    svc_details = finding.get("service_details") or {}
    if svc_details.get("service_name"):
        keys.append(f"service:{svc_details['service_name'].strip().lower()}")

    title = finding.get("title") or ""
    m_svc = re.search(r"(?:service(?: installed)?|suspicious service):\s*([^\s|]+)", title, re.IGNORECASE)
    if m_svc:
        keys.append(f"service:{m_svc.group(1).strip().lower()}")

    m_task = re.search(r"task(?: xml)? flagged:\s*([^\s|]+)", title, re.IGNORECASE)
    if m_task:
        keys.append(f"task:{m_task.group(1).strip().lower()}")

    ap = (finding.get("artifact_path") or "").strip().lower()
    if ap and not ap.endswith(".evtx") and not ap.startswith("volatile/"):
        base_ap = ap.split(" (", 1)[0]
        if base_ap and not base_ap.endswith(("software", "system", "ntuser.dat")):
            keys.append(f"artifact:{base_ap}")

    return keys


def build_correlations(case_dir):
    # Correlate findings across engines and build ATT&CK coverage summary without dropping raw items.
    findings = load_findings(case_dir)
    entity_buckets = {}
    attack_map = {}

    for f in findings:
        for k in _correlation_keys(f):
            entity_buckets.setdefault(k, []).append(f)
        for m in _infer_attack_mappings(f):
            tid = m["technique_id"]
            entry = attack_map.setdefault(
                tid,
                {
                    "technique_id": tid,
                    "name": m["name"],
                    "tactic": m["tactic"],
                    "mapping_basis": m["mapping_basis"],
                    "finding_ids": [],
                    "rationales": [],
                },
            )
            if m["mapping_basis"] == "declared":
                entry["mapping_basis"] = "declared"
            if f["id"] not in entry["finding_ids"]:
                entry["finding_ids"].append(f["id"])
            if m["rationale"] and m["rationale"] not in entry["rationales"]:
                entry["rationales"].append(m["rationale"])

    groups = []
    for key, items in sorted(entity_buckets.items()):
        sources = sorted({i.get("source", "") for i in items})
        max_sev = max(items, key=lambda x: severity_rank(x.get("severity")))["severity"]
        if len(sources) >= 2:
            status = "corroborated_incident"
        elif len(items) >= 2 or max_sev in ("Critical", "High"):
            status = "suspected_activity"
        else:
            status = "observation"
        groups.append(
            {
                "correlation_key": key,
                "status": status,
                "severity": max_sev,
                "sources": sources,
                "finding_count": len(items),
                "finding_ids": [i["id"] for i in items],
                "titles": [i["title"] for i in items[:5]],
            }
        )

    groups.sort(key=lambda g: (severity_rank(g["severity"]), g["finding_count"]), reverse=True)
    attack_summary = sorted(attack_map.values(), key=lambda x: (-len(x["finding_ids"]), x["technique_id"]))

    payload = {"groups": groups, "attack_summary": attack_summary}
    fdir = os.path.join(case_dir, "findings")
    os.makedirs(fdir, exist_ok=True)
    with open(os.path.join(fdir, "correlated.json"), "w", encoding="utf-8") as fp:
        json.dump(payload, fp, indent=2)
    return payload
