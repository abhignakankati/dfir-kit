import json
import logging
import os

import yara


def _collect_rule_files(rules_path):
    # Return sorted .yar/.yara file paths from either a single file or a directory.
    if os.path.isfile(rules_path):
        return [rules_path]
    if os.path.isdir(rules_path):
        found = []
        for root, dirs, files in os.walk(rules_path):
            dirs.sort()
            for fn in sorted(files):
                if fn.lower().endswith((".yar", ".yara")):
                    found.append(os.path.join(root, fn))
        return found
    return []


def _compile_rules(rules_path):
    # Compile rule files individually so one broken rule does not block valid rules.
    compiled = []
    for rf in _collect_rule_files(rules_path):
        try:
            compiled.append((rf, yara.compile(filepath=rf)))
        except Exception as exc:
            logging.warning("Skipping YARA rule file %s: %s", rf, exc)
    if not compiled:
        raise FileNotFoundError(f"No valid YARA rules compiled from {rules_path}")
    return compiled


def _infer_base_dir(target, case_dir=None):
    # Determine base directory for clean case-relative artifact_path values.
    if case_dir:
        return os.path.abspath(case_dir)
    abs_target = os.path.abspath(target)
    if os.path.basename(abs_target).lower() in ("artifacts", "memory"):
        return os.path.dirname(abs_target)
    return abs_target


def scan_folder(rules_file, target, out_json, case_dir=None):
    # Scan target files with YARA rule(s), log errors, and write findings JSON.
    compiled_rules = _compile_rules(rules_file)
    base_dir = _infer_base_dir(target, case_dir)
    findings = []

    if os.path.isdir(target):
        for root, dirs, files in os.walk(target):
            dirs.sort()
            for fn in sorted(files):
                path = os.path.join(root, fn)
                rel = os.path.relpath(path, base_dir).replace("\\", "/")
                for _rf, rules in compiled_rules:
                    try:
                        try:
                            big = os.path.getsize(path) > 256 * 1024 * 1024
                        except OSError:
                            big = False
                        matches = rules.match(path, timeout=3600 if big else 120)
                    except Exception as exc:
                        logging.warning("YARA scan skipped %s: %s", rel, exc)
                        break
                    for m in matches:
                        findings.append(
                            {
                                "id": f"YARA-{len(findings) + 1:04d}",
                                "source": "yara",
                                "timestamp": "",
                                "severity": "High",
                                "title": "YARA rule matched: " + m.rule,
                                "description": "File matches rule " + m.rule,
                                "artifact_path": rel,
                            }
                        )

    out_dir = os.path.dirname(os.path.abspath(out_json))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)
    return findings
