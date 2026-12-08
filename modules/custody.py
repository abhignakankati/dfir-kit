import json
import os
from datetime import datetime, timezone


def log_step(case_dir, step, tool, status, detail=""):
    # Append a chain-of-custody entry to logs/custody.json.
    path = os.path.join(case_dir, "logs", "custody.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    items = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            items = json.load(f)
    items.append(
        {
            "time": datetime.now(timezone.utc).isoformat(),
            "step": step,
            "tool": tool,
            "status": status,
            "detail": detail,
        }
    )
    with open(path, "w", encoding="utf-8") as f:
        json.dump(items, f, indent=2)
        