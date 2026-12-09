import logging
import subprocess


def run_tool(cmd, timeout=600):
    # Run an external command with timeout, logging, and safe missing-binary handling.
    logging.info("RUN: %s", " ".join(cmd))
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        logging.error("TIMEOUT after %s seconds: %s", timeout, cmd[0])
        return None
    except (FileNotFoundError, OSError) as exc:
        logging.warning("TOOL UNAVAILABLE (%s): %s", cmd[0], exc)
        return None

    logging.info("exit code %s", r.returncode)
    if r.returncode != 0 and r.stderr:
        logging.error(r.stderr[:500])
    return r