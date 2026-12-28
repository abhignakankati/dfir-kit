PORTABLE DFIR KIT - OPERATOR INSTRUCTIONS (MODE A: LIVE WINDOWS)
==================================================================
AUTHORIZED USE ONLY: Run only on computers you own or have written
permission to examine.

BEFORE YOU START
- Do NOT shut down or restart the suspected computer (powering off
  destroys live memory evidence).
- Do NOT copy files onto the computer's C: drive. Run straight from
  this USB drive.

STEPS
1. Plug this USB drive into the suspected Windows computer.
2. Double-click RUN_ME.bat.
3. Click "Yes" when Windows asks for Administrator permission.
4. Type a short Case ID (example: INC001) and press Enter.
5. Wait until the window says "Done!" and "Press any key to continue".
   - Phases 1-6 run automatically: RAM capture, live volatile data,
     disk artifacts (KAPE), bulk YARA + SigmaHQ + multi-channel EVTX
     + persistence + offline IOC analysis, correlation, SHA-256
     hashing, and HTML + PDF report generation.

WHERE TO FIND RESULTS
- Open the new Case_<ID> folder on THIS USB drive:
    Case_<ID>\report\report.html     <- Open in any browser
    Case_<ID>\report\report.pdf      <- Printable PDF report for offline analysis
    Case_<ID>\findings\timeline.csv  <- Chronological CSV event timeline
    Case_<ID>\manifest.sha256        <- SHA-256 proof of integrity
    Case_<ID>\logs\custody.json      <- Timestamped chain of custody
    Case_<ID>\logs\case_meta.json    <- Case metadata & stage statuses

VERIFY INTEGRITY MANUALLY (PowerShell)
    Get-FileHash -Algorithm SHA256 Case_<ID>\report\report.pdf

IF THE COMPUTER IS POWERED OFF
- Do NOT turn it on into Windows. Use Mode B (boot Linux from the
  Ventoy USB) so the hard drive is mounted read-only.
