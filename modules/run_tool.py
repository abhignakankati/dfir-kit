import subprocess, logging
def run_tool(cmd, timeout=600):
    logging.info("RUN: %s", " ".join(cmd))
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        logging.error("TIMEOUT after %s seconds: %s", timeout, cmd[0])
        return None
    logging.info("exit code %s", r.returncode)
    if r.returncode != 0:
        logging.error(r.stderr[:500])
    return r