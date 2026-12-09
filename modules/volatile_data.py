import os
from modules.run_tool import run_tool
VOLATILE = {
    "processes.txt":       ["tasklist", "/v"],
    "connections.txt":     ["netstat", "-ano"],
    "network_config.txt":  ["ipconfig", "/all"],
    "logged_in_users.txt": ["query", "user"],
    "scheduled_tasks.txt": ["schtasks", "/query", "/fo", "LIST", "/v"],
    "services.txt":        ["sc", "query", "state=", "all"],
    "local_users.txt":     ["net", "user"],
}
def collect_volatile(case_dir):
    for filename, cmd in VOLATILE.items():
        r = run_tool(cmd)
        if r is not None:
            with open(os.path.join(case_dir, "volatile", filename), "w") as f:
                f.write(r.stdout)