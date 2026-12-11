# Changes made after review (47 tests pass; 3 new in tests/test_fixes.py)

| # | File | Problem | Fix |
|---|------|---------|-----|
| 1 | collect.py (_finalize) | Report built AFTER manifest; its logging changed collection.log -> clean case showed TAMPERED | Build report first, disable logging, then hash |
| 2 | modules/findings.py | Duplicate finding IDs (YARA-0001 twice) | IDs made unique when loading |
| 3 | modules/hashing.py, collect.py | report.html was never integrity-checked | report/report.sha256 added and verified |
| 4 | modules/hashing.py | One unreadable / very long path aborted whole manifest | per-file try/except, \\?\ long-path prefix on Windows |
| 5 | modules/yara_scan.py | 120 s timeout skipped big memory dumps silently | 3600 s for files > 256 MB |
| 6 | modules/os_detect.py | Only warned below 4 GB free | Also warns if free space < RAM size |
| 7 | modules/run_tool.py | Windows console output decoded as UTF-8 (garbled) | uses OEM code page on Windows |
| 8 | linux_collect.sh | Could set the evidence USB read-only / re-mount it | skips already-mounted devices |

## Not changed (know these for your viva)
- persistence.py contains lab marker words (calc.exe, testupdater...) and flags every non-Microsoft Run key/task.
  Expect false positives on a real PC - document them in TEST_RESULTS.md "False positives".
- If you build collect.exe with PyInstaller, add --hidden-import for every module in modules/,
  otherwise phases are skipped. Test the exe, not only the .py.
- Dirty registry hives (.LOG1/.LOG2) are not replayed.
