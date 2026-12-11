# Testing guide (start here)

## Folder map
collect.py = the manager. modules/ = workers (one job each). tests/ = automatic checks.
templates/ = report layout. yara_rules/ = malware rules. tools/ = WinPmem + KAPE go here.
linux_collect.sh = Mode B (PC switched off).

## Step 1 - automatic tests (any PC, 5 min)
    python -m venv .venv
    .venv\Scripts\activate          (Linux/Mac: source .venv/bin/activate)
    pip install -r requirements.txt
    python -m pytest -v             -> expect: 47 passed

## Step 2 - demo report (no admin, no tools)
    python demo.py
Open Case_DEMO\report\report.html in a browser. Expect: 1 High finding (YARA EICAR),
integrity check prints [].

## Step 3 - Windows VM (VirtualBox, free Windows 11 evaluation image)
1. Take a snapshot called clean-base.
2. Put winpmem and kape in tools/ (see docs/SETUP.md and tools/README.md).
3. In the VM, Administrator PowerShell:  tests\simulate_attacks.ps1 -Stage Plant
4. Run:  .venv\Scripts\python.exe collect.py --case-id VM1 --scan-dir C:\TestLab
5. Run (Administrator):  tests\simulate_attacks.ps1 -Stage Clear   (then re-run collect for Event 1102)
6. Open Case_VM1\report\report.html. Expected findings:
   EICAR (YARA), Run key TestUpdater, task TestTask, brute force (8x 4625),
   service TestSvc (7045), user TestAttacker (4720), log cleared (1102).
7. Verify:  python -m modules.hashing Case_VM1      -> [OK]
8. Tamper test: change one byte in any file, run verify again -> [TAMPERED].
9. Fill in docs/TEST_RESULTS.md with what you saw (this is your evidence for the project).

## Step 4 - real PC
Only on your OWN PC (or with written permission). Use the USB, double-click RUN_ME.bat.
Expect many Medium findings (normal programs in Run keys/tasks) - not attacks.
Make sure the USB has free space >= your RAM size (memory dump).

## Step 5 - Mode B (optional)
Boot Ventoy + any Linux live ISO, then:  sudo bash linux_collect.sh CASE1
