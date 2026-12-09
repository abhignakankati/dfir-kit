import json
import logging
import os
from datetime import datetime, timezone


def log_step(case_dir, step, tool, status, detail=""):
    # Append a chain-of-custody entry to logs/custody.json, recovering if corrupted.
    path = os.path.join(case_dir, "logs", "custody.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    items = []
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, list):
                items = loaded
        except (OSError, json.JSONDecodeError) as exc:
            logging.warning("Resetting unreadable custody log %s: %s", path, exc)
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
