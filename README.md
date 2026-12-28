# Portable DFIR Kit (`dfir-kit`)

An offline USB-based Digital Forensics and Incident Response (DFIR) triage toolkit for Windows systems. Plug in the USB (or analyze an acquired offline image), enter a Case ID, and the kit collects volatile and disk evidence in order of volatility, runs vetted bulk YARA, SigmaHQ, multi-channel EVTX, persistence, and offline IOC analysis, correlates MITRE ATT&CK indicators, hashes every artifact (SHA-256), and generates self-contained **HTML and PDF** incident reports—with no internet connection required.

> **Authorized Use Only:** Use this toolkit only on systems you own or have written permission to examine.

---

## Two-Mode Architecture

| Mode | When to Use | What It Collects & Analyzes |
| --- | --- | --- |
| **Mode A — Live Collector** (Primary) | Target Windows PC is **powered on** | Physical RAM dump (`WinPmem`), optional Volatility 3 hook, live volatile state (`tasklist`, `netstat`, `ipconfig`, `query user`, `schtasks`, `sc`, `net user`), disk artifacts (`KAPE !BasicCollection`), bulk YARA, SigmaHQ, multi-channel EVTX, persistence, offline IOC correlation, SHA-256 manifest, HTML + PDF reports |
| **Mode B — Boot Mode** (Secondary) | Target PC is **powered off** or untrusted | Boots Linux live USB (`Ventoy`), mounts the Windows partition **read-only (`-o ro`)**, copies all `.evtx` logs, registry hives, `System32\Tasks` XMLs, and Prefetch files, then runs the same YARA, SigmaHQ, EVTX, persistence, IOC, correlation, hashing, and HTML + PDF reporting engines. *(No RAM capture possible in Mode B.)* |

---

## Detection & Analysis Engines

* **Bulk YARA Engine (`modules/yara_scan.py`, `validate_yara_rules.py`):**
  * Compiles vetted `.yar`/`.yara`/`.rule` collections into cached bulk bundles (`main_bulk.yarc` + `ext_bulk.yarc`) rather than scanning rule-by-rule.
  * Integrates local rules plus `Yara-Rules/community`, `Neo23x0/signature-base` (with real file-metadata `externals`: `filename`, `filepath`, `extension`, `filetype`, `owner`), `elastic/protections-artifacts`, and `InQuest` (**2,320 active files / 21,229 individual rules** validated on `yara-python 4.5.4`).
  * Skips **13** community `*_index.yar` wrapper files to avoid duplicate compilation and quarantines **103** unsupported/Android/DFI/syntax-broken files with exact reasons in `rule_validation/quarantined_rules.json` without modifying upstream rules.
* **SigmaHQ Event Engine (`modules/sigma_scan.py`, `validate_sigma_rules.py`):**
  * Validates `sigma_rules/` (**4,561** YAML files inspected; **2,789** supported active Windows rules across active directories / **2,473** under `*/windows` directories) and evaluates EVTX XML fields against Windows logsources (`process_creation`, `security`, `system`, `application`, `ps_script`, `sysmon`, `windefend`, etc.) with MITRE ATT&CK tag extraction.
* **Multi-Channel Official Microsoft EVTX Analyzer (`modules/evtx_catalog.py`, `modules/evtx_parser.py`):**
  * Scans **all `.evtx` channels** under `winevt\Logs\` (both Windows Logs and Applications & Services Logs such as `PowerShell`, `TaskScheduler`, `Windows Defender`, `WMI-Activity`, `OpenSSH`, `TerminalServices`, `AppLocker`, `CodeIntegrity`, `Sysmon`, and hardware/vendor logs), logging channel coverage to `findings/evtx_channels.json`.
  * Enriches service installations (`7045` System & `4697` Security) from raw XML, separating executable paths from arguments and contextually scoring routine installs (`Low`) vs unquoted paths (`Medium`) vs suspicious binaries/paths (`High`/`Critical`).
* **Persistence, Offline IOCs, Correlation & Reporting:**
  * `modules/persistence.py`: Registry `Run`/`RunOnce`/`Policies`/`Wow6432Node`, active `ControlSet\Services` (`Select\Current`), `scheduled_tasks.txt`, offline `Tasks` XMLs, Startup folders, PowerShell `ConsoleHost_history.txt`, and Prefetch execution indicators.
  * `modules/ioc_scan.py`: Offline SHA-256, IP, domain, and URL IOC matching (`findings/ioc.json`).
  * `modules/correlate.py` & `modules/timeline.py`: Cross-source entity correlation, ATT&CK summary (`findings/correlated.json`), and UTC-normalized `findings/timeline.json` + `findings/timeline.csv`.
  * `modules/report.py` & `modules/pdf_report.py`: Generates both `report/report.html` and pure-Python `report/report.pdf`, protected by `manifest.sha256` and `report/report.sha256`.

---

## Quick Start (Mode A — Developer / Test Run)

1. Install Python dependencies (see [docs/SETUP.md](docs/SETUP.md)) and place external binaries in `tools/` (see [tools/README.md](tools/README.md)):
   ```powershell
   pip install -r requirements.txt
   python collect.py --check-modules
   ```
2. Validate rules (optional if rule repositories are updated):
   ```powershell
   python validate_yara_rules.py
   python validate_sigma_rules.py
   python -m modules.yara_scan
   ```
3. Open an **Administrator** PowerShell window in `dfir-kit` and run:
   ```powershell
   python collect.py --case-id INC001 --examiner Analyst1
   ```
   Useful optional flags: `--scan-dir C:\TestLab`, `--device-id WS-01`, `--ioc-dir iocs`.
4. Review outputs in `Case_<ID>\`:
   * `report\report.html` (browser) and `report\report.pdf` (printable/offline PDF)
   * `findings\timeline.csv`, `findings\correlated.json`, `findings\evtx_channels.json`
   * `logs\custody.json`, `logs\case_meta.json`, `manifest.sha256`
5. Verify evidence integrity at any time (Python CLI or built-in Windows PowerShell):
   ```powershell
   python -m modules.hashing Case_<ID>
   Get-FileHash -Algorithm SHA256 Case_<ID>\artifacts\...\Security.evtx
   ```

---

## Repository Layout

```text
dfir-kit/
  collect.py                 Mode A & Mode B pipeline orchestrator
  linux_collect.sh           Mode B read-only Linux live-boot collector
  package_usb.py             Assembles DFIR_USB/ deployment bundle
  validate_yara_rules.py     Validates & classifies YARA rules + quarantine log
  validate_sigma_rules.py    Validates SigmaHQ YAML syntax & Windows logsource support
  pytest.ini                 Scopes pytest to tests/
  modules/                   Collection, YARA, Sigma, EVTX, persistence, IOC, memory,
                             correlation, timeline, hashing, custody, HTML & PDF reports
  templates/                 Offline Jinja2 HTML report template
  yara_rules/                Vetted YARA rules (eicar.yar + imported rule repos)
  sigma_rules/               Imported SigmaHQ YAML rule repository
  rule_validation/           Generated validation, quarantine, and coverage reports
  tools/                     External binaries (WinPmem, KAPE — gitignored)
  tests/                     Pytest unit & integration test suite
  docs/                      SPEC.md, SETUP.md, USER_GUIDE.md, TOOL_NOTES.md, TEST_RESULTS.md
```

Run tests:
```powershell
python -m pytest -v
```
*(In restricted sandboxes where MSYS2 Git Bash is blocked, run `python -m pytest --ignore=tests/test_mode_b.py -v` and `python -m pytest tests/test_mode_b.py -k "not linux_collect" -v`.)*

---

## Detection Rule Sources & References

DFIR-Kit integrates external open-source YARA and Sigma detection rule repositories alongside local triage rules. Run `python validate_yara_rules.py` or `python validate_sigma_rules.py` to regenerate the local validation and quarantine manifests.

### YARA Rule Repositories (`yara_rules/`)

| Repository / Source | Local Path | License | Total Files | Active Files | Individual Rules | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | `yara_rules/community/` | GNU-GPLv2 | 565 | 477 | 12,170 | 470 standalone + 7 helper-recovered (`000_common_rules.yar`); 13 index wrappers skipped; 75 quarantined |
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | `yara_rules/signature_base/` | DRL 1.1 | 759 | 743 | 5,878 | 730 standalone + 13 externals-recovered; 16 quarantined (`pe.number_of_signatures`) |
| [elastic/protections-artifacts](https://github.com/elastic/protections-artifacts) | `yara_rules/elastic/` | Elastic License v2 | 1,074 | 1,074 | 3,154 | Production Elastic YARA protections |
| [InQuest/yara-rules](https://github.com/InQuest/yara-rules) | `yara_rules/inquest/` | MIT License | 37 | 25 | 26 | 12 quarantined (InQuest cloud DFI externals / syntax incompatibilities) |
| Local DFIR-Kit Rules | `yara_rules/local/` | Project | 1 | 1 | 1 | `eicar.yar` baseline test signature |
| **Total** | **`yara_rules/`** | — | **2,436** | **2,320** | **21,229** | 13 index wrappers skipped; 103 quarantined in `rule_validation/quarantined_rules.json` |

### Sigma Rules & Curated References

| Repository / Source | Local Path | License | Scope / Verified Inventory |
| --- | --- | --- | --- |
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | `sigma_rules/` | DRL 1.1 | 4,561 YAML files (4,556 valid YAML, 5 invalid multi-doc files; 2,789 supported active Windows rules, including 2,473 under `*/windows`) |
| [InQuest/awesome-yara](https://github.com/InQuest/awesome-yara) | `detection_resources/awesome-yara/` | — | Curated YARA tools, guides, and ecosystem reference list (documentation resource; not executable rules) |

---

## Limitations & Future Scope

* **Limitations:** Automated preliminary triage only (not court-certified). Mode A requires Administrator privileges and touches live memory while executing; Mode B cannot capture RAM, may be blocked by Secure Boot on some UEFI systems, requires BitLocker recovery keys for encrypted drives, and does not replay dirty registry transaction logs (`.LOG1`/`.LOG2`). Volatility 3 deep memory plugin parsing runs only when `vol` is installed externally. Upstream `103` YARA files (Android/Cuckoo, `pe.number_of_signatures`, InQuest cloud DFI externals, syntax errors) and non-Windows/aggregation Sigma rules are excluded with documented reasons rather than weakened.
* **Future Scope:** Autopsy / Sleuth Kit automated ingestion, Velociraptor integration, encrypted evidence partition, machine learning classification, and Linux/macOS endpoint collection targets.
