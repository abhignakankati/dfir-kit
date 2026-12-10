import os
import shutil

REQUIRED_USB_ITEMS = ["RUN_ME.bat", "README.txt", "templates", "yara_rules", "tools"]


def assemble_usb(repo_root=".", dest_dir="DFIR_USB"):
    # Assemble the Stage F DFIR_USB folder from built artifacts and repo assets.
    repo_root = os.path.abspath(repo_root)
    dest_dir = os.path.abspath(dest_dir)
    os.makedirs(dest_dir, exist_ok=True)

    # Mode B runs on Linux (cannot use collect.exe), so the script sources go on the USB too.
    for filename in ("RUN_ME.bat", "README.txt", "linux_collect.sh", "collect.py", "requirements.txt"):
        src = os.path.join(repo_root, filename)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(dest_dir, filename))

    exe_src = os.path.join(repo_root, "dist", "collect.exe")
    if os.path.exists(exe_src):
        shutil.copy2(exe_src, os.path.join(dest_dir, "collect.exe"))

    for folder in ("templates", "yara_rules", "tools", "modules", "wheels"):
        src_dir = os.path.join(repo_root, folder)
        if os.path.isdir(src_dir):
            shutil.copytree(src_dir, os.path.join(dest_dir, folder), dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

    return verify_usb_layout(dest_dir)


def verify_usb_layout(dest_dir):
    # Return a list of missing required files/folders in DFIR_USB, plus executable presence.
    missing = [item for item in REQUIRED_USB_ITEMS if not os.path.exists(os.path.join(dest_dir, item))]
    has_runner = (
        os.path.exists(os.path.join(dest_dir, "collect.exe"))
        or os.path.exists(os.path.join(dest_dir, "python", "python.exe"))
    )
    if not has_runner:
        missing.append("collect.exe (or python/python.exe)")
    return missing


if __name__ == "__main__":
    missing_items = assemble_usb()
    if missing_items:
        print("USB assembled with missing item(s):", ", ".join(missing_items))
        raise SystemExit(1)
    print("DFIR_USB layout complete and verified!")