import json
import logging
import os
import xml.etree.ElementTree as ET

from Registry import Registry

SUSPICIOUS_MARKERS = (
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\programdata\\",
    "-enc",
    "-encodedcommand",
    "frombase64string",
    "invoke-expression",
    "downloadstring",
    "calc.exe",
    "testupdater",
    "testsvc",
    "testtask",
)

_PS_HIST_SUSPICIOUS = (
    "-enc",
    "-encodedcommand",
    "frombase64string",
    "invoke-expression",
    "iex ",
    "downloadstring",
    "net.webclient",
    "wevtutil cl",
    "sc create",
    "sc.exe create",
    "schtasks /create",
    "reg add",
    "net user ",
)

_STARTUP_EXTS = (".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk", ".scr")


def _is_suspicious(text):
    # Return True if command/path matches suspicious Stage C3 or lab attack markers.
    low = (text or "").lower()
    return any(m in low for m in SUSPICIOUS_MARKERS)


def read_run_keys(hive_path, key_paths):
    # Read values from Run/RunOnce/Winlogon registry keys in an offline hive.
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


def parse_task_xml_files(artifacts_dir, case_dir=None):
    # Parse offline Windows/System32/Tasks XML files for both Mode A and Mode B.
    tasks = []
    if not os.path.isdir(artifacts_dir):
        return tasks
    base = case_dir or os.path.dirname(artifacts_dir)

    for root, dirs, files in os.walk(artifacts_dir):
        dirs.sort()
        norm_root = root.replace("\\", "/").lower()
        idx = norm_root.find("/windows/system32/tasks")
        if idx == -1:
            continue
        sub_task_dir = norm_root[idx + len("/windows/system32/tasks") :].lstrip("/")
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, base).replace("\\", "/")
            task_name = "\\" + (f"{sub_task_dir}/{fn}" if sub_task_dir else fn).replace("/", "\\")
            try:
                raw = open(full, "rb").read()
                text = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8", errors="replace")
                tree = ET.fromstring(text.lstrip("\ufeff"))
            except Exception:
                continue

            cmds = []
            author = ""
            user_id = ""
            for elem in tree.iter():
                tag = elem.tag.split("}", 1)[-1]
                if tag == "Command" and elem.text:
                    cmds.append(elem.text.strip())
                elif tag == "Arguments" and elem.text and cmds:
                    cmds[-1] = f"{cmds[-1]} {elem.text.strip()}"
                elif tag == "Author" and elem.text and not author:
                    author = elem.text.strip()
                elif tag == "UserId" and elem.text and not user_id:
                    user_id = elem.text.strip()

            cmd_str = " ; ".join(cmds)
            if not task_name.lower().startswith("\\microsoft\\") or _is_suspicious(cmd_str) or _is_suspicious(task_name):
                tasks.append({
                    "name": task_name,
                    "command": cmd_str,
                    "author": author,
                    "user_id": user_id,
                    "artifact_path": rel,
                })
    return tasks


def scan_startup_folders(artifacts_dir, case_dir=None):
    # Flag executable/script/shortcut files placed in Windows Startup folders.
    hits = []
    if not os.path.isdir(artifacts_dir):
        return hits
    base = case_dir or os.path.dirname(artifacts_dir)
    for root, dirs, files in os.walk(artifacts_dir):
        dirs.sort()
        norm = root.replace("\\", "/").lower()
        if "start menu/programs/startup" not in norm:
            continue
        for fn in sorted(files):
            if fn.lower() == "desktop.ini" or not fn.lower().endswith(_STARTUP_EXTS):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, base).replace("\\", "/")
            hits.append({"name": fn, "artifact_path": rel})
    return hits


def scan_powershell_history(artifacts_dir, case_dir=None):
    # Scan PSReadLine ConsoleHost_history.txt files for suspicious command entries.
    hits = []
    if not os.path.isdir(artifacts_dir):
        return hits
    base = case_dir or os.path.dirname(artifacts_dir)
    for root, dirs, files in os.walk(artifacts_dir):
        dirs.sort()
        for fn in sorted(files):
            if fn.lower() != "consolehost_history.txt":
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, base).replace("\\", "/")
            try:
                with open(full, encoding="utf-8", errors="replace") as f:
                    for lineno, line in enumerate(f, start=1):
                        s = line.strip()
                        if s and any(m in s.lower() for m in _PS_HIST_SUSPICIOUS):
                            hits.append({"line": lineno, "command": s[:240], "artifact_path": rel})
            except OSError:
                continue
    return hits


def scan_execution_artifacts(artifacts_dir, case_dir=None):
    # Check Prefetch filenames for suspicious markers (evidence of execution, not persistence).
    hits = []
    if not os.path.isdir(artifacts_dir):
        return hits
    base = case_dir or os.path.dirname(artifacts_dir)
    for root, dirs, files in os.walk(artifacts_dir):
        dirs.sort()
        norm = root.replace("\\", "/").lower()
        if not norm.endswith("/prefetch"):
            continue
        for fn in sorted(files):
            if not fn.lower().endswith(".pf"):
                continue
            if any(m in fn.lower() for m in ("powershell", "cmd.exe", "mshta", "wscript", "cscript", "certutil", "bitsadmin", "rundll32", "regsvr32")):
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, base).replace("\\", "/")
                hits.append({"name": fn, "artifact_path": rel})
    return hits


def scan_persistence(case_dir):
    # Scan offline hives, Task XMLs, Startup, PS history, Prefetch, and scheduled_tasks.txt.
    findings = []
    artifacts_dir = os.path.join(case_dir, "artifacts")
    seen_tasks = set()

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
                                "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
                                "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
                                "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                            ],
                        )
                    elif low == "ntuser.dat":
                        entries = read_run_keys(
                            full,
                            [
                                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                                "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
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
                                    "confidence": "high",
                                    "title": f"Suspicious service: {svc['name']}",
                                    "description": f"ImagePath: {svc['image']}",
                                    "artifact_path": f"{rel} ({svc_key})",
                                }
                            )
                        continue

                    for entry in entries:
                        sev = "High" if _is_suspicious(entry["data"]) or _is_suspicious(entry["name"]) else "Medium"
                        conf = "high" if sev == "High" else "medium"
                        findings.append(
                            {
                                "id": f"PERS-{len(findings) + 1:04d}",
                                "source": "registry",
                                "timestamp": "",
                                "severity": sev,
                                "confidence": conf,
                                "title": f"Autostart Run key: {entry['name']}",
                                "description": entry["data"],
                                "artifact_path": f"{rel} ({entry['key']})",
                            }
                        )
                except Exception as exc:
                    logging.warning("Skipping unreadable hive %s: %s", rel, exc)

        # Offline Task XML files (works in both Mode A and Mode B)
        for task in parse_task_xml_files(artifacts_dir, case_dir=case_dir):
            seen_tasks.add(task["name"].lower())
            sev = "High" if _is_suspicious(task["command"]) or _is_suspicious(task["name"]) else "Medium"
            findings.append(
                {
                    "id": f"PERS-{len(findings) + 1:04d}",
                    "source": "registry",
                    "timestamp": "",
                    "severity": sev,
                    "confidence": "high" if sev == "High" else "medium",
                    "title": f"Scheduled task XML flagged: {task['name']}",
                    "description": f"Command: {task['command'] or 'Unavailable'} | User: {task['user_id'] or 'Unavailable'}",
                    "artifact_path": task["artifact_path"],
                }
            )

        for st in scan_startup_folders(artifacts_dir, case_dir=case_dir):
            sev = "High" if _is_suspicious(st["name"]) else "Medium"
            findings.append(
                {
                    "id": f"PERS-{len(findings) + 1:04d}",
                    "source": "registry",
                    "timestamp": "",
                    "severity": sev,
                    "confidence": "medium",
                    "title": f"Startup folder item: {st['name']}",
                    "description": "Executable/script/shortcut present in Windows Startup folder",
                    "artifact_path": st["artifact_path"],
                }
            )

        for ps in scan_powershell_history(artifacts_dir, case_dir=case_dir):
            findings.append(
                {
                    "id": f"PERS-{len(findings) + 1:04d}",
                    "source": "registry",
                    "timestamp": "",
                    "severity": "High",
                    "confidence": "medium",
                    "title": f"Suspicious PowerShell history command (line {ps['line']})",
                    "description": ps["command"],
                    "artifact_path": ps["artifact_path"],
                }
            )

        for pf in scan_execution_artifacts(artifacts_dir, case_dir=case_dir):
            findings.append(
                {
                    "id": f"PERS-{len(findings) + 1:04d}",
                    "source": "registry",
                    "timestamp": "",
                    "severity": "Informational",
                    "confidence": "medium",
                    "title": f"Prefetch execution artifact: {pf['name']}",
                    "description": "Prefetch indicates prior binary execution (not proof of persistence by itself)",
                    "artifact_path": pf["artifact_path"],
                }
            )

    tasks_path = os.path.join(case_dir, "volatile", "scheduled_tasks.txt")
    for task in parse_scheduled_tasks(tasks_path):
        if task["name"].lower() in seen_tasks:
            continue
        sev = "High" if _is_suspicious(task["command"]) or _is_suspicious(task["name"]) else "Medium"
        findings.append(
            {
                "id": f"PERS-{len(findings) + 1:04d}",
                "source": "volatile",
                "timestamp": "",
                "severity": sev,
                "confidence": "high" if sev == "High" else "medium",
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
