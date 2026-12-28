# DFIR Kit Specification (`SPEC.md`)

## 1. Case Folder Layout (Fixed)

```text
Case_<ID>/
  memory/           memory dump(s)
  artifacts/        KAPE output: event logs, registry hives, browser files
  volatile/         processes.txt, connections.txt, services.txt, ...
  findings/         yara.json, events.json, evtx_channels.json, sigma.json, persistence.json, ioc.json, correlated.json, timeline.json, timeline.csv
  report/           report.html, report.pdf, report.sha256
  logs/             collection.log, custody.json, case_meta.json
  manifest.sha256
```

## 2. Findings JSON Format

All detection modules (`yara_scan.py`, `evtx_parser.py`, `persistence.py`) must output a JSON array of objects using this exact schema:

```json
{
  "id": "YARA-0001",
  "source": "yara",
  "timestamp": "2026-07-14T10:32:05Z",
  "severity": "High",
  "title": "EICAR test file detected",
  "description": "File matches rule Test_EICAR_Marker",
  "artifact_path": "artifacts/C/Users/test/Downloads/eicar.txt"
}
```

- `source`: `"yara"` | `"sigma"` | `"evtx"` | `"registry"` | `"volatile"` | `"ioc"`
- `severity`: `"Informational"` | `"Low"` | `"Medium"` | `"High"` | `"Critical"`
- `timestamp`: ISO-8601 UTC string (or `""` if not applicable)

## 3. Module Contract

| Module | Owner | Function to provide | Output |
| --- | --- | --- | --- |
| `os_detect.py` | P1 | `check_environment()` | log lines, stops if not admin |
| `hashing.py` | P1 | `write_manifest(case_dir)`, `verify_manifest(case_dir)` | `manifest.sha256` |
| `custody.py` | P1 | `log_step(case_dir, step, tool, status, detail)` | `logs/custody.json` |
| `run_tool.py` | P2 | `run_tool(cmd, timeout)` | returns result or `None` |
| `memory.py` | P2 | `capture_memory(case_dir, winpmem_path)` | `memory/memory.raw` |
| `volatile_data.py` | P2 | `collect_volatile(case_dir)` | `volatile/*.txt` |
| `artifacts.py` | P2 | `collect_kape(case_dir, kape_path)` | `artifacts/...` |
| `yara_scan.py` | P2 | `scan_folder(rules_file, target, out_json)` | `findings/yara.json` |
| `evtx_parser.py` | P2 | `scan_event_logs(case_dir)` | `findings/events.json` |
| `persistence.py` | P2 | `scan_persistence(case_dir)` | `findings/persistence.json` |
| `timeline.py` | P1 | `build_timeline(case_dir)` | `findings/timeline.json` |
| `report.py` | P1 | `build_report(case_dir, case_info)` | `report/report.html`, `report/report.pdf` |
| `linux_collect.sh` | P2 | run on live Linux | copies files into Case folder layout |

## 4. Coding Rules

- Every external tool is started only through `run_tool()`.
- No hard-coded personal paths (such as `C:\Users\Ravi`). Paths come from a config dictionary in `collect.py`.
- Every phase is wrapped in `try/except`; log the error and continue.
- Write output only into the Case folder.
- Each function has a one-line comment saying what it does.
- Tests (`pytest`) for hashing and timeline at least.
- `report/report.html` is generated after `manifest.sha256` because it embeds the manifest hashes, so `verify_manifest()` excludes `report/report.html` and `manifest.sha256`.