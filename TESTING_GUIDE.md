# Testing guide (start here)

## Folder map
`collect.py` = the pipeline manager. `modules/` = workers (collection, bulk YARA, SigmaHQ, multi-channel EVTX, persistence, IOC, correlation, timeline, hashing, HTML + PDF reports). `tests/` = automatic checks. `templates/` = HTML report layout. `yara_rules/` = YARA rules. `sigma_rules/` = SigmaHQ YAML rules. `tools/` = WinPmem + KAPE go here. `linux_collect.sh` = Mode B (PC switched off).

## Step 1 - automatic tests & rule validation (any PC, 5 min)
    pip install -r requirements.txt
    python collect.py --check-modules     -> expect: 10/10 passed
    python validate_yara_rules.py         -> expect: 2,320 active files (21,229 rules), 13 index skipped, 103 quarantined
    python validate_sigma_rules.py        -> expect: 2,789 supported active Windows rules (4,561 YAML checked)
    python -m modules.yara_scan           -> expect: Bulk YARA ready: 21229 rules in 2 bundle(s)
    python -m pytest -v                   -> expect: 64 passed in a normal Git Bash/PowerShell terminal (62 Python tests + 2 bash Mode B tests)

## Step 2 - demo report (no admin, no tools)
    python demo.py
Open `Case_DEMO\report\report.html` in a browser and `Case_DEMO\report\report.pdf` in any PDF viewer.
Expect: High YARA EICAR finding(s), integrity check prints `[]`.

## Step 3 - Windows VM (VirtualBox, free Windows 11 evaluation image)
1. Take a snapshot called `clean-base`.
2. Put WinPmem and KAPE in `tools/` (see `docs/SETUP.md` and `tools/README.md`).
3. In the VM, Administrator PowerShell: `testkit\simulate_attacks_staged.ps1 -Stage Plant`
4. Run: `python collect.py --case-id VM1 --scan-dir C:\TestLab`
5. Run (Administrator): `testkit\simulate_attacks_staged.ps1 -Stage Clear` (then re-run `collect.py --case-id VM2` for Event 1102).
6. Open `Case_VM1\report\report.html` and `Case_VM1\report\report.pdf`. Expected findings:
   EICAR (YARA), Run key `TestUpdater`, task `TestTask`, brute force (8x `4625`),
   service `TestSvc` (`7045`), user `TestAttacker` (`4720`), Sigma matches, and Event `1102` in `VM2`.
7. Verify: `python -m modules.hashing Case_VM1` -> `[OK]`.
8. Tamper test: change one byte in any file (or `report.pdf`), run verify again -> `[TAMPERED]`.
9. Fill in `docs/TEST_RESULTS.md` with what you saw.

## Step 4 - real PC
Only on your OWN PC (or with written permission). Use the USB, double-click `RUN_ME.bat`.
Expect Medium/Informational findings (normal programs in Run keys/tasks and routine diagnostic logs).
Make sure the USB has free space >= your RAM size (memory dump).

## Step 5 - Mode B (optional)
Boot Ventoy + any Linux live ISO, then: `sudo bash linux_collect.sh CASE1`
