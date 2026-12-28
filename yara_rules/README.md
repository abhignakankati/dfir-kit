# YARA Rule Repositories (`yara_rules/`)

This directory holds local and upstream open-source YARA rule sets compiled in bulk by `modules/yara_scan.py` and audited by `validate_yara_rules.py`.

## Upstream Sources & Licenses

| Source | Upstream Repository | Local Folder | License | Total Files | Active Files | Individual Rules |
| --- | --- | --- | --- | --- | --- | --- |
| Yara-Rules Community | https://github.com/Yara-Rules/rules | `yara_rules/community/` | GNU-GPLv2 (`LICENSE`) | 565 | 477 | 12,170 |
| Neo23x0 Signature Base | https://github.com/Neo23x0/signature-base | `yara_rules/signature_base/` | DRL 1.1 (`LICENSE`) | 759 | 743 | 5,878 |
| Elastic Protections Artifacts | https://github.com/elastic/protections-artifacts | `yara_rules/elastic/` | Elastic License v2 (`LICENSE.txt`) | 1,074 | 1,074 | 3,154 |
| InQuest YARA Rules | https://github.com/InQuest/yara-rules | `yara_rules/inquest/` | MIT License (`LICENSE`) | 37 | 25 | 26 |
| Local Baseline Rules | — | `yara_rules/local/` | Project | 1 | 1 | 1 |
| **Total** | — | **`yara_rules/`** | — | **2,436** | **2,320** | **21,229** |

## Related Detection Repositories

- **SigmaHQ Rules (`sigma_rules/`):** https://github.com/SigmaHQ/sigma (Detection Rule License 1.1) — scanned via `modules/sigma_scan.py` and audited via `validate_sigma_rules.py`.
- **InQuest Awesome YARA (`detection_resources/awesome-yara/`):** https://github.com/InQuest/awesome-yara — curated YARA reference list (non-executable documentation).

## Validation & Bulk Compilation Notes

- Run `python validate_yara_rules.py` from the repository root to re-verify rule compilation and regenerate `rule_validation/quarantined_rules.json` and `rule_validation/yara_validation_report.md`.
- Run `python -m modules.yara_scan` to confirm bulk bundle compilation (`21,229` active rules across `2` bundles; `13` community index wrapper files skipped; `103` incompatible files quarantined).
