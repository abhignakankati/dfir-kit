import os, json, yara
def scan_folder(rules_file, target, out_json):
    rules = yara.compile(filepath=rules_file)
    findings, n = [], 0
    for root, _, files in os.walk(target):
        for fn in files:
            path = os.path.join(root, fn)
            try:
                matches = rules.match(path, timeout=120)
            except Exception:
                continue
            for m in matches:
                n += 1
                findings.append({"id": "YARA-%04d" % n, "source": "yara",
                    "timestamp": "", "severity": "High",
                    "title": "YARA rule matched: " + m.rule,
                    "description": "File matches rule " + m.rule,
                    "artifact_path": path})
    with open(out_json, "w") as f:
        json.dump(findings, f, indent=2)
    return findings