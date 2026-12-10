import json
import logging
import os
import shutil
from datetime import datetime, timezone


def log_step(case_dir, step, tool, status, detail=""):
    # Append a chain-of-custody entry to logs/custody.json, backing up if corrupted.
    path = os.path.join(case_dir, "logs", "custody.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    items = []
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, list):
                items = loaded
            else:
                raise ValueError("custody.json root is not a JSON list")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = f"{path}.corrupt.{stamp}"
            try:
                shutil.copy2(path, backup)
            except OSError:
                backup = "(backup failed)"
            logging.warning("Backed up unreadable custody log to %s: %s", backup, exc)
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
