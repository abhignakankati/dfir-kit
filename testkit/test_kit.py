#!/usr/bin/env python3
"""
test_kit.py - helper checks for testing the DFIR kit (standard library only).

Run from the repo root (or the USB folder that contains collect.py):

  python testkit/test_kit.py preflight
  python testkit/test_kit.py yara-selftest
  python testkit/test_kit.py verify  Case_X --scenario plant
  python testkit/test_kit.py custody Case_X
  python testkit/test_kit.py tamper-test Case_X

Scenarios for `verify`:
  plant      Mode A, after `-Stage Plant`   (4625 cluster, 4720, 7045, Run key, service, task)
  clear      Mode A, after `-Stage Clear`   (1102 present; 4625 and 4720 gone)
  modeb      Mode B, after `-Stage Plant`   (same as plant, but no scheduled task, see docs)
  modeb-clear Mode B, after `-Stage Clear`
"""
import argparse
import glob
import hashlib
import json
import os
import platform
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OK, BAD, INFO = "PASS", "FAIL", "INFO"
results = []


def rec(status, name, detail=""):
    results.append((status, name, detail))
    print(f"[{status}] {name}" + (f"  -  {detail}" if detail else ""))


def summary():
    fails = sum(1 for s, _, _ in results if s == BAD)
    passes = sum(1 for s, _, _ in results if s == OK)
    print(f"\nSummary: {passes} passed, {fails} failed, {len(results) - passes - fails} info")
    return 1 if fails else 0


# ------------------------------------------------------------------ preflight
def total_ram_gb():
    try:
        if os.name == "nt":
            import ctypes

            class MS(ctypes.Structure):
                _fields_ = [("l", ctypes.c_ulong), ("m", ctypes.c_ulong), ("tp", ctypes.c_ulonglong)] + \
                           [(f"x{i}", ctypes.c_ulonglong) for i in range(5)]
            ms = MS(); ms.l = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))
            return ms.tp / 2**30
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30
    except Exception:
        return None


def fs_type(path):
    try:
        if os.name == "nt":
            import ctypes
            buf = ctypes.create_unicode_buffer(32)
            root = os.path.splitdrive(os.path.abspath(path))[0] + "\\"
            ctypes.windll.kernel32.GetVolumeInformationW(root, None, 0, None, None, None, buf, 32)
            return buf.value
        best, fs = "", ""
        for line in open("/proc/mounts"):
            dev, mnt, t = line.split()[:3]
            if os.path.abspath(path).startswith(mnt) and len(mnt) >= len(best):
                best, fs = mnt, t
        return fs
    except Exception:
        return ""


def cmd_preflight(_):
    print(f"Platform: {platform.platform()} | Python {platform.python_version()}")
    v = sys.version_info
    rec(OK if v >= (3, 9) else BAD, "Python 3.9+", platform.python_version())
    for mod, pipname in (("yara", "yara-python"), ("Evtx", "python-evtx"), ("Registry", "python-registry"), ("jinja2", "jinja2")):
        try:
            __import__(mod); rec(OK, f"import {mod}")
        except Exception as e:
            rec(BAD, f"import {mod}", f"pip install {pipname}  ({e.__class__.__name__})")
    for rel in ("collect.py", "modules", "templates/report.html.j2", "yara_rules/eicar.yar"):
        rec(OK if os.path.exists(os.path.join(ROOT, rel)) else BAD, f"file {rel}")
    try:
        import yara
        yara.compile(filepath=os.path.join(ROOT, "yara_rules", "eicar.yar")); rec(OK, "YARA rule compiles")
    except Exception as e:
        rec(BAD, "YARA rule compiles", str(e))
    if os.name == "nt":
        for rel in ("tools/winpmem", "tools/kape/kape.exe"):
            p = os.path.join(ROOT, rel)
            has = os.path.exists(p) and (os.path.isfile(p) or any(f.lower().endswith(".exe") for f in os.listdir(p)))
            rec(OK if has else BAD, f"Mode A tool {rel}", "" if has else "missing (Mode A memory/disk steps will be skipped)")
        try:
            import ctypes
            adm = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            adm = False
        rec(OK if adm else BAD, "Running as Administrator", "" if adm else "re-open the terminal as Administrator")
    else:
        rec(OK if os.geteuid() == 0 else INFO, "Running as root", "needed for linux_collect.sh")
        for t in ("ntfs-3g", "lsblk", "blockdev", "findmnt"):
            rec(OK if shutil.which(t) else BAD, f"command {t}")
    ram, free = total_ram_gb(), shutil.disk_usage(ROOT).free / 2**30
    fs = fs_type(ROOT)
    rec(INFO, "Kit drive filesystem", fs or "unknown")
    if fs.lower() in ("fat32", "vfat", "fat"):
        rec(BAD, "Filesystem allows files > 4 GB", "FAT32 cannot hold a RAM dump - use exFAT or NTFS")
    if ram:
        rec(OK if free > ram * 1.3 else BAD, f"Free space ({free:.1f} GB) vs RAM ({ram:.1f} GB)",
            "need roughly RAM x 1.3 plus artifacts")
    return summary()


# ------------------------------------------------------------------ yara self-test
def cmd_yara(_):
    try:
        from modules.yara_scan import scan_folder
    except Exception as e:
        rec(BAD, "import modules.yara_scan", str(e)); return summary()
    tmp = tempfile.mkdtemp()
    try:
        with open(os.path.join(tmp, "eicar.txt"), "w") as f:
            f.write("X5O!P%@AP[4\\PZX54(P^)7CC)7}" + "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
        with open(os.path.join(tmp, "clean.txt"), "w") as f:
            f.write("hello world")
        out = os.path.join(tmp, "yara.json")
        found = scan_folder(os.path.join(ROOT, "yara_rules", "eicar.yar"), tmp, out)
        names = [os.path.basename(x["artifact_path"]) for x in found]
        rec(OK if names == ["eicar.txt"] else BAD, "YARA flags only the EICAR file", f"matched: {names}")
        rec(OK if os.path.exists(out) else BAD, "yara.json written")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return summary()


# ------------------------------------------------------------------ verify
def load_findings(case):
    items = []
    for p in sorted(glob.glob(os.path.join(case, "findings", "*.json"))):
        if os.path.basename(p) == "timeline.json":
            continue
        try:
            items += json.load(open(p, encoding="utf-8"))
        except Exception as e:
            rec(BAD, f"read {os.path.basename(p)}", str(e))
    return items


def has(items, text, sev=None):
    return [i for i in items if text.lower() in i["title"].lower() and (sev is None or i["severity"] == sev)]


EXPECT = {
    "plant": dict(
        must=[("Possible brute-force attack", "High"), ("User account created", None), ("New service installed", None),
              ("Autostart Run key: TestUpdater", None), ("Suspicious service: TestSvc", None),
              ("Scheduled task flagged: \\TestTask", None)],
        absent=[("Audit log cleared", "log not cleared yet")]),
    "clear": dict(
        must=[("Audit log cleared", "Critical"), ("New service installed", None)],
        absent=[("Possible brute-force attack", "erased by log clear"), ("User account created", "erased by log clear")]),
    "modeb": dict(
        must=[("Possible brute-force attack", "High"), ("User account created", None), ("New service installed", None),
              ("Autostart Run key: TestUpdater", None), ("Suspicious service: TestSvc", None)],
        absent=[("Audit log cleared", "log not cleared yet")],
        note="Scheduled task is NOT expected in Mode B (only read from volatile data)."),
}
EXPECT["modeb-clear"] = dict(must=EXPECT["clear"]["must"], absent=EXPECT["clear"]["absent"])


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def manifest_bad(case):
    bad = []
    for line in open(os.path.join(case, "manifest.sha256"), encoding="utf-8"):
        line = line.rstrip("\n")
        if not line:
            continue
        d, rel = line.split(" ", 1)
        p = os.path.join(case, rel)
        if not os.path.exists(p) or sha(p) != d:
            bad.append(rel)
    return bad


def cmd_verify(a):
    case = a.case
    if not os.path.isdir(case):
        rec(BAD, "case folder exists", case); return summary()
    exp = EXPECT[a.scenario]
    items = load_findings(case)
    rec(INFO, "findings loaded", f"{len(items)} total")
    for text, sev in exp["must"]:
        m = has(items, text, sev)
        rec(OK if m else BAD, f"detected: {text}" + (f" ({sev})" if sev else ""), f"{len(m)} finding(s)")
    for text, why in exp["absent"]:
        m = has(items, text)
        rec(OK if not m else BAD, f"correctly absent: {text}", why if not m else f"unexpected {len(m)} finding(s)")
    if exp.get("note"):
        rec(INFO, exp["note"])
    e = [i for i in items if "eicar" in i["title"].lower() or i["source"] == "yara"]
    rec(INFO, "EICAR/YARA findings", f"{len(e)} (expected only if the EICAR file is inside artifacts/)")
    # integrity + outputs
    try:
        bad = manifest_bad(case)
        rec(OK if not bad else BAD, "manifest.sha256 verifies", f"{len(bad)} bad" if bad else "")
    except FileNotFoundError:
        rec(BAD, "manifest.sha256 exists")
    rp = os.path.join(case, "report", "report.html")
    rec(OK if os.path.exists(rp) and os.path.getsize(rp) > 2000 else BAD, "report.html created")
    tl = os.path.join(case, "findings", "timeline.json")
    rec(OK if os.path.exists(tl) else BAD, "timeline.json created")
    if a.scenario.startswith("modeb"):
        rec(OK if os.path.isdir(os.path.join(case, "artifacts")) and not os.listdir(os.path.join(case, "memory")) else BAD,
            "Mode B: artifacts present, memory/ empty (expected)")
    else:
        mem = os.path.join(case, "memory")
        rec(OK if os.path.isdir(mem) and os.listdir(mem) else BAD, "Mode A: memory dump present",
            "" if os.path.isdir(mem) and os.listdir(mem) else "WinPmem step skipped or failed")
    return summary()


# ------------------------------------------------------------------ custody
def cmd_custody(a):
    p = os.path.join(a.case, "logs", "custody.json")
    if not os.path.exists(p):
        rec(BAD, "custody.json exists"); return summary()
    steps = json.load(open(p, encoding="utf-8"))
    for s in steps:
        st = OK if s["status"] == "ok" else (INFO if s["status"] == "skipped" else BAD)
        rec(st, f"{s['step']} / {s['tool']}", f"{s['status']} {str(s.get('detail', ''))[:70]}")
    return summary()


# ------------------------------------------------------------------ tamper test
def cmd_tamper(a):
    tmp = tempfile.mkdtemp()
    try:
        dst = os.path.join(tmp, "copy")
        shutil.copytree(a.case, dst)
        rec(OK if not manifest_bad(dst) else BAD, "untouched copy verifies clean")
        target = None
        for line in open(os.path.join(dst, "manifest.sha256"), encoding="utf-8"):
            rel = line.rstrip("\n").split(" ", 1)[1]
            fp = os.path.join(dst, rel)
            if os.path.isfile(fp) and os.path.getsize(fp) > 0 and rel.startswith(("findings/", "volatile/", "artifacts/")):
                target = fp; break
        if not target:
            rec(BAD, "found an evidence file to modify"); return summary()
        data = bytearray(open(target, "rb").read()); data[0] ^= 0xFF
        open(target, "wb").write(bytes(data))
        bad = manifest_bad(dst)
        rec(OK if bad else BAD, "tampered copy is detected", f"flagged: {bad[:1]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return summary()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preflight").set_defaults(fn=cmd_preflight)
    sub.add_parser("yara-selftest").set_defaults(fn=cmd_yara)
    v = sub.add_parser("verify"); v.add_argument("case"); v.add_argument("--scenario", choices=list(EXPECT), required=True)
    v.set_defaults(fn=cmd_verify)
    c = sub.add_parser("custody"); c.add_argument("case"); c.set_defaults(fn=cmd_custody)
    t = sub.add_parser("tamper-test"); t.add_argument("case"); t.set_defaults(fn=cmd_tamper)
    a = ap.parse_args()
    sys.exit(a.fn(a))


if __name__ == "__main__":
    main()
