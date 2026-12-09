# Test results

Procedure after every big change: restore snapshot **clean-base** -> run `tests/simulate_attacks.ps1`
-> run the kit as Administrator -> open the report -> fill the table -> run `verify_manifest`.

## Mode A (live collector)

| Date | Build / tag | Attack | Expected | Found? (Y/N) | Notes / screenshot |
|------|-------------|--------|----------|--------------|--------------------|
| | | EICAR file | YARA hit, High | | |
| | | Run key | Autostart finding | | |
| | | Scheduled task | Task flagged | | |
| | | Brute force (8x 4625) | "Possible brute-force attack", High | | |
| | | New service | Event 7045, High | | |
| | | New user | Event 4720, High | | |
| | | Log clearing | Event 1102, Critical | | |

Hash verification: `verify_manifest` returned (empty list = pass): ______
Tamper test (one byte changed): mismatch reported? ______

## Mode B (boot mode)

| Date | Disk source | Event logs copied | Hives copied | Report produced | Notes |
|------|-------------|-------------------|--------------|-----------------|-------|
| | | | | | |

## False positives

| Finding | Why it is not an attack | Rule changed |
|---------|-------------------------|--------------|
| | | |

## Detection rate
Attacks planted: 7   Detected: __   Rate: __ %