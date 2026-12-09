import os
from modules.run_tool import run_tool
def capture_memory(case_dir, winpmem_path):
    out = os.path.join(case_dir, "memory", "memory.raw")
    run_tool([winpmem_path, out], timeout=3600)
    return out