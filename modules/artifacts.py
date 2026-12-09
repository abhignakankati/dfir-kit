import os
from modules.run_tool import run_tool
def collect_kape(case_dir, kape_path, source="C:"):
    dest = os.path.join(case_dir, "artifacts")
    cmd = [kape_path, "--tsource", source, "--tdest", dest,
           "--target", "!BasicCollection"]
    return run_tool(cmd, timeout=3600)