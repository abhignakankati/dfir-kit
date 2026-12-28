# Operator User Guide

> **Authorized Use Only:** Run this toolkit only on machines you own or have written authorization to investigate.

## 1. Choosing Mode A vs. Mode B
* **Use Mode A (Live Collector)** if the suspected Windows computer is **already powered on**. Do **not** shut it down first—powering off destroys RAM evidence.
* **Use Mode B (Boot Mode)** if the computer is **already powered off** or cannot be trusted to run Windows tools.

## 2. Running Mode A (Live Windows)
1. Plug in the DFIR USB drive (do **not** copy tools onto `C:\`—output is written directly into `Case_<ID>` on the USB).
2. Launch `RUN_ME.bat` (or open PowerShell **as Administrator** in the kit folder and run `collect.py`, optionally passing `--scan-dir C:\TestLab` to include a specific folder in the YARA scan).
3. Enter a short **Case ID** (letters, numbers, `-`, `_`, e.g., `INC2026_01`).
4. Wait for phases `[1/6]` through `[6/6]` to complete:
   * `[1/6]` Environment check (verifies Administrator rights, OS, RAM, free space)
   * `[2/6]` Physical memory capture (`memory/memory.raw`)
   * `[3/6]` Live volatile data (`volatile/*.txt`)
   * `[4/6]` Disk artifacts via KAPE (`artifacts/`)
   * `[5/6]` YARA, Event Log, and Persistence scanning (`findings/`)
   * `[6/6]` Timeline generation, SHA-256 manifest, and HTML + PDF reports (`report/report.html`, `report/report.pdf`)

## 2b. Running Mode B (powered-off PC)
1. Do **not** boot Windows. Boot the PC from the Ventoy USB and choose the Linux live ISO.
2. Open a terminal in the USB folder and run: `sudo bash linux_collect.sh INC2026_01`
   (add the partition, e.g. `/dev/sda3`, if the script cannot find it: use `lsblk` to check).
3. The script mounts the Windows disk **read-only**, copies event logs and registry hives into `Case_<ID>/artifacts/`, then runs detection, hashing and the report.
4. If it reports a **BitLocker** volume, the recovery key is needed. Nothing is collected without it.
5. Open `Case_<ID>/report/report.html` or `Case_<ID>/report/report.pdf`. The report is marked "Mode B": no RAM or live process data.
6. If packages are missing in the live system, install them offline first (see `docs/SETUP.md`, section 5).

## 3. Reading the Incident Report
Open `Case_<ID>/report/report.html` in any web browser or `Case_<ID>/report/report.pdf` in any PDF viewer:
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

You can also verify any individual file manually using built-in Windows PowerShell (no Python needed):
```powershell
Get-FileHash -Algorithm SHA256 Case_<ID>\artifacts\...\Security.evtx
```
Compare the output hash against the matching line in `Case_<ID>\manifest.sha256`.

## 5. Known Limitations
* **Not court-certified:** Provides automated preliminary triage; consult a certified forensic examiner for legal proceedings.
* **Mode A footprint:** Running on a live OS touches RAM and requires Administrator rights.
* **Mode B constraints:** Cannot capture RAM; BitLocker-encrypted disks require the recovery key; Secure Boot may require adjustment on some UEFI machines.