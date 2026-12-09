# Operator User Guide

> **Authorized Use Only:** Run this toolkit only on machines you own or have written authorization to investigate.

## 1. Choosing Mode A vs. Mode B
* **Use Mode A (Live Collector)** if the suspected Windows computer is **already powered on**. Do **not** shut it down first—powering off destroys RAM evidence.
* **Use Mode B (Boot Mode)** if the computer is **already powered off** or cannot be trusted to run Windows tools.

## 2. Running Mode A (Live Windows)
1. Plug in the DFIR USB drive (do **not** copy tools onto `C:\`—output is written directly into `Case_<ID>` on the USB).
2. Launch `RUN_ME.bat` (or open PowerShell **as Administrator** in the kit folder and run `collect.py`).
3. Enter a short **Case ID** (letters, numbers, `-`, `_`, e.g., `INC2026_01`).
4. Wait for phases `[1/6]` through `[6/6]` to complete:
   * `[1/6]` Environment check (verifies Administrator rights, OS, RAM, free space)
   * `[2/6]` Physical memory capture (`memory/memory.raw`)
   * `[3/6]` Live volatile data (`volatile/*.txt`)
   * `[4/6]` Disk artifacts via KAPE (`artifacts/`)
   * `[5/6]` YARA, Event Log, and Persistence scanning (`findings/`)
   * `[6/6]` Timeline generation, SHA-256 manifest, and HTML report (`report/report.html`)

## 3. Reading the Incident Report
Open `Case_<ID>/report/report.html` in any web browser:
* **Case Summary & Overall Severity Badge:** Shows `Clean`, `Low`, `Medium`, `High`, or `Critical` plus per-severity counts.
* **Findings & Timeline:** Prioritized suspicious items and chronological events.
* **Evidence List & Chain of Custody:** Lists every collected file with its SHA-256 digest and timestamped tool log (`logs/custody.json`).
* **Recommended Actions:** Concrete immediate containment steps tailored to what was found.

## 4. Verifying Evidence Integrity (Tamper Check)
To prove collected files have not been modified since acquisition:
```bash
python -m modules.hashing Case_<ID>
```
* Exit code `0` (`[OK]`) means every file matches `manifest.sha256`.
* Exit code `1` (`[TAMPERED]`) lists any modified or missing files.

## 5. Known Limitations
* **Not court-certified:** Provides automated preliminary triage; consult a certified forensic examiner for legal proceedings.
* **Mode A footprint:** Running on a live OS touches RAM and requires Administrator rights.
* **Mode B constraints:** Cannot capture RAM; BitLocker-encrypted disks require the recovery key; Secure Boot may require adjustment on some UEFI machines.
