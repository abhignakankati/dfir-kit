import json
import os
import re
from pathlib import Path

import yara

ROOT = Path(__file__).resolve().parent
RULES_DIR = ROOT / "yara_rules"
REPORT_DIR = ROOT / "rule_validation"

EXTENSIONS = {".yar", ".yara", ".rule"}
LOKI_EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
COMMON_HELPER_REL = "yara_rules/community/malware/000_common_rules.yar"

REPO_PROVENANCE = {
    "local": {"name": "local", "license": "Repository MIT/local", "url": "local"},
    "community": {
        "name": "Yara-Rules/rules",
        "license": "GNU-GPLv2 (see yara_rules/community/LICENSE)",
        "url": "https://github.com/Yara-Rules/rules",
    },
    "signature_base": {
        "name": "Neo23x0/signature-base",
        "license": "Detection Rule License 1.1 (see yara_rules/signature_base/LICENSE)",
        "url": "https://github.com/Neo23x0/signature-base",
    },
    "elastic": {
        "name": "elastic/protections-artifacts",
        "license": "Elastic License v2 (see yara_rules/elastic/LICENSE.txt)",
        "url": "https://github.com/elastic/protections-artifacts",
    },
    "inquest": {
        "name": "InQuest/yara-rules",
        "license": "See yara_rules/inquest/LICENSE",
        "url": "https://github.com/InQuest/yara-rules",
    },
}

_EXT_VAR_RE = re.compile(r'undefined identifier "(filename|filepath|extension|filetype|owner)"')


def repo_of(rel_path):
    # Identify the source repository key from a root-relative POSIX path.
    parts = Path(rel_path).parts
    if len(parts) >= 3 and parts[0] == "yara_rules":
        return parts[1] if parts[1] in REPO_PROVENANCE else "local"
    return "local"


def is_index_file(path):
    # Return True for Yara-Rules aggregator index files that only include other files.
    p = Path(path)
    name = p.name.lower()
    return "community" in p.parts and (name == "index.yar" or name == "index_w_mobile.yar" or name.endswith("_index.yar"))


def is_utility_or_non_windows(rel_path):
    # Identify utility building-block rules and deprecated/mobile directories not enabled on Windows.
    p = Path(rel_path)
    parts_low = [x.lower() for x in p.parts]
    if "community" in parts_low and "utils" in parts_low:
        return "excluded_utility_helper", "Disabled community/utils helper rule (not included in community index.yar; e.g. broad regex matchers)"
    if "community" in parts_low and "deprecated" in parts_low:
        return "excluded_deprecated", "Upstream deprecated community rule directory"
    if "community" in parts_low and "mobile_malware" in parts_low:
        return "excluded_non_windows", "Mobile malware rule directory (outside Windows triage scope)"
    return None


def _quarantine_category(rel_path, err_msg):
    # Categorize an unrecoverable YARA compilation error with an exact documented reason.
    low = err_msg.lower()
    if "labs.inquest.net" in rel_path.lower() or "new_file" in low:
        return "unsupported_inquest_dfi_externals", "Requires InQuest DFI platform external variables (new_file/positives/tags)"
    if "number_of_signatures" in low:
        return "unsupported_pe_authenticode", "Requires Authenticode pe.number_of_signatures (not enabled in this yara-python build)"
    if "cuckoo" in low or "androguard" in low or any(
        k in low for k in ('"certificate"', '"package_name"', '"service"', '"activity"', '"receiver"', '"app_name"', '"permission"', '"network"', '"sync"')
    ):
        return "unsupported_module_androguard_cuckoo", "Requires cuckoo/androguard/magic module not compiled in yara-python"
    if "undefined identifier \"owner\"" in low:
        return "unsupported_external_owner", "Requires Unix/process owner external variable"
    if "unterminated string" in low or "syntax error" in low:
        return "upstream_syntax_error", "Malformed string/syntax in upstream rule file"
    return "compile_error", err_msg


def _extract_rule_names(compiled_rules):
    # Return list of rule identifiers from a compiled yara.Rules object.
    return [r.identifier for r in compiled_rules]


def discover_rule_files(rules_dir=RULES_DIR):
    # Recursively discover all .yar, .yara, and .rule files under rules_dir.
    base = Path(rules_dir)
    if not base.exists():
        return []
    return sorted(
        path for path in base.rglob("*")
        if path.is_file() and path.suffix.lower() in EXTENSIONS
    )


def validate_rules(rules_dir=RULES_DIR, report_dir=REPORT_DIR, root_dir=ROOT):
    # Validate, classify, recover legitimate dependencies, and quarantine unsupported YARA rules.
    rule_files = discover_rule_files(rules_dir)
    helper_path = Path(root_dir) / COMMON_HELPER_REL
    helper_src = helper_path.read_text(encoding="utf-8", errors="replace") if helper_path.exists() else ""

    valid = []
    recovered_externals = []
    recovered_helper = []
    index_skipped = []
    excluded_policy = []
    quarantined = []
    by_source = {}
    total_rules_loaded = 0

    for rule_file in rule_files:
        rel_path = rule_file.relative_to(root_dir).as_posix()
        repo = repo_of(rel_path)
        stats = by_source.setdefault(
            repo,
            {
                "provenance": REPO_PROVENANCE.get(repo, REPO_PROVENANCE["local"]),
                "candidate_files": 0,
                "valid_files": 0,
                "recovered_files": 0,
                "index_skipped_files": 0,
                "excluded_policy_files": 0,
                "quarantined_files": 0,
                "rules_loaded": 0,
            },
        )
        stats["candidate_files"] += 1

        if is_index_file(rel_path):
            index_skipped.append({
                "file": rel_path,
                "source": repo,
                "status": "index_skipped",
                "reason": "Aggregator index file; standalone rules are discovered directly to avoid duplicate compilation",
            })
            stats["index_skipped_files"] += 1
            continue

        policy = is_utility_or_non_windows(rel_path)
        if policy is not None:
            cat, reason = policy
            entry = {
                "file": rel_path,
                "source": repo,
                "status": "quarantined",
                "category": cat,
                "reason": reason,
                "error": reason,
                "can_revalidate": True,
            }
            excluded_policy.append(entry)
            quarantined.append(entry)
            stats["excluded_policy_files"] += 1
            stats["quarantined_files"] += 1
            continue

        try:
            compiled = yara.compile(filepath=str(rule_file))
            names = _extract_rule_names(compiled)
            total_rules_loaded += len(names)
            stats["valid_files"] += 1
            stats["rules_loaded"] += len(names)
            valid.append({
                "file": rel_path,
                "source": repo,
                "status": "valid",
                "rule_count": len(names),
                "rules": names,
            })
            continue
        except Exception as exc:
            err_msg = str(exc)

        # Attempt legitimate recovery 1: documented LOKI/THOR file-metadata externals
        if _EXT_VAR_RE.search(err_msg):
            try:
                compiled = yara.compile(filepath=str(rule_file), externals=LOKI_EXTERNALS)
                names = _extract_rule_names(compiled)
                total_rules_loaded += len(names)
                stats["recovered_files"] += 1
                stats["rules_loaded"] += len(names)
                recovered_externals.append({
                    "file": rel_path,
                    "source": repo,
                    "status": "recovered_with_externals",
                    "externals": sorted(LOKI_EXTERNALS.keys()),
                    "rule_count": len(names),
                    "rules": names,
                })
                continue
            except Exception as exc2:
                err_msg = str(exc2)

        # Attempt legitimate recovery 2: community/malware/000_common_rules.yar helper rules (is__elf, etc.)
        if helper_src and "community/malware/" in rel_path and "undefined identifier" in err_msg:
            try:
                combined = helper_src + "\n" + rule_file.read_text(encoding="utf-8", errors="replace")
                compiled = yara.compile(source=combined)
                names = _extract_rule_names(compiled)
                total_rules_loaded += len(names)
                stats["recovered_files"] += 1
                stats["rules_loaded"] += len(names)
                recovered_helper.append({
                    "file": rel_path,
                    "source": repo,
                    "status": "recovered_with_helper",
                    "dependency": COMMON_HELPER_REL,
                    "rule_count": len(names),
                    "rules": names,
                })
                continue
            except Exception as exc3:
                err_msg = str(exc3)

        cat, reason = _quarantine_category(rel_path, err_msg)
        q_entry = {
            "file": rel_path,
            "source": repo,
            "status": "quarantined",
            "category": cat,
            "reason": reason,
            "error": err_msg,
            "can_revalidate": True,
        }
        quarantined.append(q_entry)
        stats["quarantined_files"] += 1

    active_files = len(valid) + len(recovered_externals) + len(recovered_helper)
    report = {
        "yara_version": yara.__version__,
        "total_files": len(rule_files),
        "active_executable_files": active_files,
        "valid_files": len(valid),
        "recovered_with_externals_files": len(recovered_externals),
        "recovered_with_helper_files": len(recovered_helper),
        "index_skipped_files": len(index_skipped),
        "quarantined_files": len(quarantined),
        "failed_files": len(quarantined),
        "total_rules_loaded": total_rules_loaded,
        "by_source": by_source,
        "valid": valid,
        "recovered_with_externals": recovered_externals,
        "recovered_with_helper": recovered_helper,
        "index_skipped": index_skipped,
        "quarantined": quarantined,
        "failed": quarantined,
    }

    report_dir = Path(report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / "validation_report.json"
    quarantine_path = report_dir / "quarantined_rules.json"
    with report_path.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    with quarantine_path.open("w", encoding="utf-8") as f:
        json.dump(quarantined, f, indent=2)
    return report


def main():
    # Run YARA rule validation and print a summary table.
    print(f"YARA version: {yara.__version__}")
    print("Validating and classifying candidate rule files...\n")
    report = validate_rules()
    print("=" * 60)
    print("YARA VALIDATION & TRIAGE COMPLETED")
    print("=" * 60)
    print(f"Total candidate files          : {report['total_files']}")
    print(f"Active executable files        : {report['active_executable_files']}")
    print(f"  - Valid standalone           : {report['valid_files']}")
    print(f"  - Recovered (LOKI externals) : {report['recovered_with_externals_files']}")
    print(f"  - Recovered (helper include) : {report['recovered_with_helper_files']}")
    print(f"Index wrapper files skipped    : {report['index_skipped_files']}")
    print(f"Quarantined / excluded         : {report['quarantined_files']}")
    print(f"Total individual YARA rules    : {report['total_rules_loaded']}")
    print(f"\nReports saved to: {REPORT_DIR}")


if __name__ == "__main__":
    main()
