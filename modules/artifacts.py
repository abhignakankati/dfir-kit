import os

from modules.run_tool import run_tool


def collect_kape(case_dir, kape_path, source="C:"):
    # Collect disk artifacts using KAPE and verify non-empty output.
    dest = os.path.join(case_dir, "artifacts")
    os.makedirs(dest, exist_ok=True)
    cmd = [
        kape_path,
        "--tsource",
        source,
        "--tdest",
        dest,
        "--target",
        "!BasicCollection",
    ]
    r = run_tool(cmd, timeout=3600)
    if r is None:
        raise RuntimeError("KAPE timed out or could not be executed")
    if r.returncode != 0:
        detail = (r.stderr or r.stdout or "").strip()[:200]
        raise RuntimeError(f"KAPE exited with code {r.returncode}: {detail}")
    if not os.listdir(dest):
        raise RuntimeError(f"KAPE finished without writing artifacts to {dest}")
    return dest
