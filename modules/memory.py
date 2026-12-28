import json
import logging
import os
import shutil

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


def analyze_memory_dump(case_dir, vol_path=None):
    # Optionally run Volatility 3 plugins on memory/memory.raw when available; never fake success.
    mem_dir = os.path.join(case_dir, "memory")
    dump_path = os.path.join(mem_dir, "memory.raw")
    status = {"available": False, "dump_present": os.path.exists(dump_path), "plugins": {}, "reason": ""}

    if not os.path.exists(dump_path) or os.path.getsize(dump_path) == 0:
        status["reason"] = "No memory dump present (Mode B or memory acquisition skipped)"
        return status

    exe = vol_path or shutil.which("vol") or shutil.which("vol.py")
    if not exe or (not os.path.exists(exe) and not shutil.which(exe)):
        status["reason"] = "Volatility 3 CLI ('vol') not installed; YARA memory scan still applies"
        logging.info(status["reason"])
        return status

    status["available"] = True
    for plugin in ("windows.pslist", "windows.netscan", "windows.cmdline"):
        r = run_tool([exe, "-f", dump_path, "-r", "json", plugin], timeout=1800)
        if r is not None and r.returncode == 0 and r.stdout:
            out_file = os.path.join(mem_dir, f"{plugin}.json")
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(r.stdout)
            status["plugins"][plugin] = "ok"
        else:
            status["plugins"][plugin] = "failed"
    return status
