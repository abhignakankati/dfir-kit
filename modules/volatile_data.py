import logging
import os

from modules.run_tool import run_tool

VOLATILE = {
    "processes.txt": ["tasklist", "/v"],
    "connections.txt": ["netstat", "-ano"],
    "network_config.txt": ["ipconfig", "/all"],
    "logged_in_users.txt": ["query", "user"],
    "scheduled_tasks.txt": ["schtasks", "/query", "/fo", "LIST", "/v"],
    "services.txt": ["sc", "query", "state=", "all"],
    "local_users.txt": ["net", "user"],
}


def collect_volatile(case_dir):
    # Collect live volatile system state into volatile/*.txt with UTF-8 output.
    out_dir = os.path.join(case_dir, "volatile")
    os.makedirs(out_dir, exist_ok=True)
    succeeded = 0
    failed = []

    for filename, cmd in VOLATILE.items():
        r = run_tool(cmd)
        if r is None or r.returncode != 0:
            reason = "unavailable/timeout" if r is None else f"exit {r.returncode}"
            logging.warning("Volatile command '%s' failed (%s)", " ".join(cmd), reason)
            failed.append(filename)
            continue
        with open(os.path.join(out_dir, filename), "w", encoding="utf-8") as f:
            f.write(r.stdout or "")
        succeeded += 1

    if succeeded == 0:
        raise RuntimeError("All volatile collection commands failed")
    summary = f"{succeeded}/{len(VOLATILE)} ok"
    if failed:
        summary += f" (failed: {', '.join(failed)})"
    return summary
