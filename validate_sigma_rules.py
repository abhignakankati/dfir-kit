import json
from collections import Counter
from pathlib import Path

import yaml

from modules.sigma_scan import UnsupportedSigmaRule, validate_sigma_rule

ROOT = Path(__file__).resolve().parent
SIGMA_DIR = ROOT / "sigma_rules"
REPORT_DIR = ROOT / "rule_validation"


def validate_sigma_rules(sigma_dir=SIGMA_DIR, report_dir=REPORT_DIR, root_dir=ROOT):
    # Validate YAML syntax and engine execution support across the entire SigmaHQ repository.
    base = Path(sigma_dir)
    yaml_files = sorted(
        p for p in base.rglob("*")
        if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    ) if base.exists() else []

    yaml_valid = 0
    yaml_invalid = []
    supported = []
    unsupported = []
    by_dir = Counter()
    by_logsource = Counter()
    unsupported_reasons = Counter()

    for yf in yaml_files:
        rel = yf.relative_to(root_dir).as_posix()
        top_sub = yf.relative_to(base).parts[0] if len(yf.relative_to(base).parts) > 1 else "root"
        by_dir[top_sub] += 1

        try:
            doc = yaml.safe_load(yf.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(doc, dict):
                raise ValueError("Top-level YAML is not a mapping")
            yaml_valid += 1
        except Exception as exc:
            yaml_invalid.append({"file": rel, "error": str(exc)})
            continue

        is_active_windows = top_sub in ("rules", "rules-emerging-threats", "rules-threat-hunting")
        if not is_active_windows:
            reason = f"Non-active directory '{top_sub}'"
            unsupported.append({"file": rel, "reason": reason})
            unsupported_reasons[reason] += 1
            continue

        try:
            validate_sigma_rule(doc)
            ls = doc.get("logsource") or {}
            ls_key = f"{ls.get('product')}/{ls.get('category') or '-'}/{ls.get('service') or '-'}"
            by_logsource[ls_key] += 1
            supported.append({"file": rel, "id": doc.get("id"), "title": doc.get("title"), "logsource": ls_key})
        except UnsupportedSigmaRule as exc:
            reason = str(exc)
            unsupported.append({"file": rel, "reason": reason})
            unsupported_reasons[reason.split(":")[0]] += 1

    report = {
        "total_yaml_files": len(yaml_files),
        "yaml_valid_files": yaml_valid,
        "yaml_invalid_files": len(yaml_invalid),
        "supported_windows_rules": len(supported),
        "unsupported_or_excluded_rules": len(unsupported),
        "by_directory": dict(by_dir),
        "supported_by_logsource": dict(by_logsource.most_common()),
        "top_unsupported_reasons": dict(unsupported_reasons.most_common(20)),
        "yaml_invalid": yaml_invalid,
    }

    report_dir = Path(report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    out = report_dir / "sigma_validation_report.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main():
    rep = validate_sigma_rules()
    print("=" * 60)
    print("SIGMAHQ VALIDATION & COVERAGE REPORT")
    print("=" * 60)
    print(f"Total YAML files             : {rep['total_yaml_files']}")
    print(f"Valid YAML files             : {rep['yaml_valid_files']}")
    print(f"Invalid YAML files           : {rep['yaml_invalid_files']}")
    print(f"Supported active Windows     : {rep['supported_windows_rules']}")
    print(f"Unsupported / non-Windows    : {rep['unsupported_or_excluded_rules']}")
    print("Top logsources:", list(rep["supported_by_logsource"].items())[:8])


if __name__ == "__main__":
    main()
