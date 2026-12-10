import json
import logging
import os

from Registry import Registry

SUSPICIOUS_MARKERS = (
    "\\temp\\",
    "\\appdata\\",
    "\\downloads\\",
    "\\users\\public\\",
    "-enc",
    "-encodedcommand",
    "frombase64string",
    "calc.exe",
    "testupdater",
    "testsvc",
    "testtask",
)


def _is_suspicious(text):
    # Return True if command/path matches suspicious Stage C3 or lab attack markers.
    low = (text or "").lower()
    return any(m in low for m in SUSPICIOUS_MARKERS)


def read_run_keys(hive_path, key_paths):
    # Read values from Run/RunOnce registry keys in an offline hive.
    reg = Registry.Registry(hive_path)
    found = []
    for kp in key_paths:
        try:
            key = reg.open(kp)
        except Registry.RegistryKeyNotFoundException:
            continue
        for v in key.values():
            found.append({"key": kp, "name": v.name(), "data": str(v.value())})
    return found


def _resolve_services_key(reg):
    # Resolve active ControlSetNNN\Services via Select\Current, defaulting to ControlSet001.
    try:
        current = int(reg.open("Select").value("Current").value())
        return f"ControlSet{current:03d}\\Services"
    except Exception:
        return "ControlSet001\\Services"


def read_suspicious_services(system_hive_path):
    # Inspect active ControlSet\Services ImagePath values and return suspicious entries.
    reg = Registry.Registry(system_hive_path)
    found = []
    services_key = _resolve_services_key(reg)
    try:
        services = reg.open(services_key)
    except Registry.RegistryKeyNotFoundException:
        return found
    for sub in services.subkeys():
        try:
            image = str(sub.value("ImagePath").value())
        except Registry.RegistryValueNotFoundException:
            continue
        if _is_suspicious(image) or _is_suspicious(sub.name()):
            found.append({"name": sub.name(), "image": image, "key": f"{services_key}\\{sub.name()}"})
    return found


def parse_scheduled_tasks(txt_path):
    # Parse schtasks LIST output and return non-Microsoft or suspicious scheduled tasks.
    if not os.path.exists(txt_path):
        return []
    tasks = []
    current_name = ""
    current_cmd = ""
    with open(txt_path, encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line:
                if current_name and (
                    not current_name.startswith("\\Microsoft\\") or _is_suspicious(current_cmd) or _is_suspicious(current_name)
                ):
                    tasks.append({"name": current_name, "command": current_cmd})
                current_name = ""
                current_cmd = ""
                continue
            if line.startswith("TaskName:"):
                current_name = line.split(":", 1)[1].strip()
            elif line.startswith("Task To Run:"):
                current_cmd = line.split(":", 1)[1].strip()
    if current_name and (
        not current_name.startswith("\\Microsoft\\") or _is_suspicious(current_cmd) or _is_suspicious(current_name)
    ):
        tasks.append({"name": current_name, "command": current_cmd})
    return tasks


def scan_persistence(case_dir):
    # Scan offline hives and scheduled_tasks.txt, writing findings/persistence.json.
    findings = []
    artifacts_dir = os.path.join(case_dir, "artifacts")

    if os.path.isdir(artifacts_dir):
        for root, dirs, files in os.walk(artifacts_dir):
            dirs.sort()
            for fn in sorted(files):
                low = fn.lower()
                if low not in ("software", "ntuser.dat", "system"):
                    continue
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, case_dir).replace("\\", "/")
                try:
                    if low == "software":
                        entries = read_run_keys(
                            full,
                            [
                                "Microsoft\\Windows\\CurrentVersion\\Run",
                                "Microsoft\\Windows\\CurrentVersion\\RunOnce",
                            ],
                        )
                    elif low == "ntuser.dat":
                        entries = read_run_keys(
                            full,
                            [
                                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                            ],
                        )
                    else:
                        for svc in read_suspicious_services(full):
                            svc_key = svc.get("key", f"ControlSet001\\Services\\{svc['name']}")
                            findings.append(
                                {
                                    "id": f"PERS-{len(findings) + 1:04d}",
                                    "source": "registry",
                                    "timestamp": "",
                                    "severity": "High",
                                    "title": f"Suspicious service: {svc['name']}",
                                    "description": f"ImagePath: {svc['image']}",
                                    "artifact_path": f"{rel} ({svc_key})",
                                }
                            )
                        continue

                    for entry in entries:
                        sev = "High" if _is_suspicious(entry["data"]) or _is_suspicious(entry["name"]) else "Medium"
                        findings.append(
                            {
                                "id": f"PERS-{len(findings) + 1:04d}",
                                "source": "registry",
                                "timestamp": "",
                                "severity": sev,
                                "title": f"Autostart Run key: {entry['name']}",
                                "description": entry["data"],
                                "artifact_path": f"{rel} ({entry['key']})",
                            }
                        )
                except Exception as exc:
                    logging.warning("Skipping unreadable hive %s: %s", rel, exc)

    tasks_path = os.path.join(case_dir, "volatile", "scheduled_tasks.txt")
    for task in parse_scheduled_tasks(tasks_path):
        sev = "High" if _is_suspicious(task["command"]) or _is_suspicious(task["name"]) else "Medium"
        findings.append(
            {
                "id": f"PERS-{len(findings) + 1:04d}",
                "source": "volatile",
                "timestamp": "",
                "severity": sev,
                "title": f"Scheduled task flagged: {task['name']}",
                "description": task["command"] or "Scheduled task detected",
                "artifact_path": "volatile/scheduled_tasks.txt",
            }
        )

    findings_dir = os.path.join(case_dir, "findings")
    os.makedirs(findings_dir, exist_ok=True)
    out_path = os.path.join(findings_dir, "persistence.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)
    return findings