# Portable DFIR Kit (`dfir-kit`)

An offline USB-based Digital Forensics and Incident Response (DFIR) triage toolkit for small businesses. Plug in the USB, enter a Case ID, and the kit collects volatile and disk evidence in order of volatility, scans for malware and persistence, writes a SHA-256 chain-of-custody manifest, and generates a self-contained HTML incident report—with no internet connection required.

> **Authorized Use Only:** Use this toolkit only on systems you own or have written permission to examine.

---

## Two-Mode Architecture

| Mode | When to Use | What It Collects |
| --- | --- | --- |
| **Mode A — Live Collector** (Primary) | Target Windows PC is **powered on** | Memory dump (WinPmem), live volatile data (processes, connections, users, tasks, services), disk artifacts (KAPE), YARA/EVTX/persistence detection, SHA-256 manifest, HTML report |
| **Mode B — Boot Mode** (Secondary) | Target PC is **powered off** or untrusted | Boots Linux live USB (Ventoy), mounts Windows partition **read-only (`-o ro`)**, copies event logs, registry hives, and user hives, then runs detection, hashing, and report. *(No RAM capture possible in Mode B.)* |

---

## Quick Start (Mode A — Developer / Test Run)

1. Follow [docs/SETUP.md](docs/SETUP.md) to set up `.venv` and place external binaries in `tools/`.
2. Open an **Administrator** PowerShell window in the `dfir-kit` folder and run:
   ```powershell
   .\.venv\Scripts\python.exe collect.py
   ```
   *(Or pass the ID non-interactively: `.\.venv\Scripts\python.exe collect.py --case-id INC001`.)*
3. Open `Case_<ID>\report\report.html` in any browser or `Case_<ID>\report\report.pdf` in any PDF viewer.
4. Verify evidence integrity at any time:
   ```powershell
   .\.venv\Scripts\python.exe -m modules.hashing Case_<ID>
   ```

---

## Repository Layout

```text
dfir-kit/
  collect.py              Main Mode A pipeline orchestrator
  modules/                Collection, detection, custody, hashing, timeline, report
  templates/              Offline Jinja2 HTML report template
  yara_rules/             YARA rules (e.g. eicar.yar)
  tools/                  External binaries (WinPmem, KAPE — gitignored)
  tests/                  Pytest unit & end-to-end test suite
  docs/                   SPEC.md, SETUP.md, USER_GUIDE.md
```

Run unit tests:
```bash
python -m pytest -v
```

---

## Limitations & Future Scope

* **Limitations:** Automated preliminary triage only (not court-certified). Mode A requires Administrator privileges and touches live memory while executing; Mode B cannot capture RAM, may be blocked by Secure Boot on some UEFI systems, and requires BitLocker recovery keys for encrypted drives.
* **Future Scope (not built in this MVP):** Autopsy / Sleuth Kit automated ingestion, Velociraptor integration, encrypted evidence partition, machine learning classification, and Linux/macOS targets.