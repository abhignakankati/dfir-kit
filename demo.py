"""Quick demo: builds a fake case with an EICAR test file, runs detection + hashing + report.
Run:  python demo.py      then open Case_DEMO*/report/report.html
Works on any OS, no Administrator, no WinPmem/KAPE needed."""
import os
import collect
from modules.hashing import verify_manifest

EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
cd = collect.create_case("DEMO", os.getcwd())
collect.setup_logger(cd)
with open(os.path.join(cd, "artifacts", "eicar.txt"), "w") as f:
    f.write(EICAR)
cfg = dict(CONFIG := collect.CONFIG)
collect.run_phase_yara(cd, cfg)
collect._finalize(cd, cfg)
print("Integrity check (empty list = intact):", verify_manifest(cd))
