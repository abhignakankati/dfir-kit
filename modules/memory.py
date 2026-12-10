import os

from modules.run_tool import run_tool


def capture_memory(case_dir, winpmem_path):
    # Acquire physical RAM via WinPmem and verify a non-empty dump was created.
    mem_dir = os.path.join(case_dir, "memory")
    os.makedirs(mem_dir, exist_ok=True)
    out = os.path.join(mem_dir, "memory.raw")

    if "mini" in os.path.basename(winpmem_path).lower():
        cmd = [winpmem_path, out]
    else:
        cmd = [winpmem_path, "acquire", out]

    r = run_tool(cmd, timeout=3600)
    if r is None:
        raise RuntimeError("WinPmem timed out or could not be executed")
    if r.returncode != 0:
        detail = (r.stderr or r.stdout or "").strip()[:200]
        raise RuntimeError(f"WinPmem exited with code {r.returncode}: {detail}")
    if not os.path.exists(out) or os.path.getsize(out) == 0:
        raise RuntimeError(f"WinPmem did not produce a valid memory dump at {out}")
    return out
