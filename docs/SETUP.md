# Setup Guide

## 1. Prerequisites
* **Git** (with Git Bash)
* **Python 3.11 or 3.12** *(Recommended — `yara-python` provides prebuilt Windows wheels for 3.11–3.13. On Python 3.14+, `pip` compiles from source and requires Microsoft Visual C++ Build Tools.)*
* **VirtualBox** (for running the isolated Windows test VM)

## 2. Python Environment
Inside `dfir-kit`:

```bash
python -m venv .venv
source .venv/Scripts/activate      # Git Bash on Windows
pip install -r requirements.txt
```

If `yara-python` fails to build on Python 3.14 without C++ Build Tools:
* **Option A (Recommended):** Install Python 3.12 and recreate `.venv` with `py -3.12 -m venv .venv`.
* **Option B:** Install Microsoft C++ Build Tools (*Desktop development with C++* workload) and re-run `pip install yara-python`.

Verify setup by running the test suite:
```bash
python -m pytest -v
```

## 3. External Tools (`tools/` — Gitignored)
`.exe` binaries are intentionally excluded by `.gitignore`. Download and place them manually:
* **WinPmem** → `tools/winpmem/winpmem.exe` (from Velocidex/WinPmem releases)
* **KAPE** → `tools/kape/kape.exe` along with its `Targets/` folder (from Kroll)
* **YARA rules** → `yara_rules/` (keep `eicar.yar` plus tested rule sets)

## 4. Windows Test VM (Isolated Lab)
* Windows 10/11 VM (4 GB RAM, 2 CPUs, 50 GB disk), local account.
* Enable Process Creation auditing (`Event ID 4688`) as Administrator:
  ```cmd
  auditpol /set /subcategory:"Process Creation" /success:enable
  ```
* Add a VM-only Defender exclusion on `C:\TestLab` (for harmless EICAR tests), take a **`clean-base`** snapshot, and set VM networking to **Host-only / Disabled** before testing attacks.

## 5. Offline Python Wheels (For USB / Mode B)
On a machine with internet matching the target OS & Python version:
```bash
pip download -r requirements.txt -d wheels
```
Copy `wheels/` to the USB and install offline with:
```bash
pip install --no-index --find-links wheels -r requirements.txt
```