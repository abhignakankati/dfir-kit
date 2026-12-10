# Setup guide

## 1. Software (both laptops)
Git (Git Bash), Python 3.11+ (tick "Add Python to PATH"), VS Code, VirtualBox.

```bash
git config --global user.name "Your Name"
git config --global user.email "you@example.com"
git clone https://github.com/abhignakankati/dfir-kit.git
cd dfir-kit
python -m venv .venv
source .venv/Scripts/activate      # Git Bash on Windows
pip install -r requirements.txt
```

## 2. yara-python will not install?
Use **Python 3.12** (recommended — PyPI provides prebuilt Windows wheels for 3.11–3.13, no compiler needed):
`py -3.12 -m venv .venv` then `pip install -r requirements.txt`.
On Python 3.14+, install **Microsoft Visual C++ Build Tools** (*Desktop development with C++*) before running `pip install -r requirements.txt`.

## 3. Test VM (Person 2)
1. Windows 10/11 evaluation ISO, VirtualBox VM: 4 GB RAM, 2 CPUs, 50 GB disk, local account.
2. Inside the VM only: turn off real-time protection or exclude `C:\TestLab`.
3. Enable process auditing (as Administrator): `auditpol /set /subcategory:"Process Creation" /success:enable`
4. Set network to Host-only or disabled, then take snapshot **clean-base**.

## 3b. Running the tests
```bash
pytest
```

## 4. Running the kit
- Mode A (Windows, live): double-click `RUN_ME.bat`, or `python collect.py` from an Administrator prompt.
- Mode B (powered-off PC): boot the Ventoy USB into the Linux live ISO, then `sudo bash linux_collect.sh`.

## 5. Mode B offline Python packages
On a computer with internet (same OS and Python version as the live system):
```bash
pip download -r requirements.txt -d wheels
```
Copy `wheels/` to the USB. In the live system:
```bash
pip install --no-index --find-links wheels -r requirements.txt
```

## 6. Verify evidence integrity
```bash
python -m modules.hashing Case_TEST1
```
Exit code `0` (`[OK]`) means all evidence files match `manifest.sha256` and no extra files were injected; exit code `1` lists any modified, missing, or unexpected files.
