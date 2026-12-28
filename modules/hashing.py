import hashlib
import os
import sys


def _lp(path):
    # Windows: prefix absolute paths with \\?\ so paths over 260 characters still open.
    if os.name == "nt":
        path = os.path.abspath(path)
        if not path.startswith("\\\\?\\"):
            return "\\\\?\\" + path
    return path


def sha256_file(path, chunk=1024 * 1024):
    # Compute and return the hex SHA-256 digest of a file in chunks.
    h = hashlib.sha256()
    with open(_lp(path), "rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def write_manifest(case_dir, name="manifest.sha256"):
    # Hash every file in case_dir, write manifest.sha256, and return the file count.
    lines = []
    for root, dirs, files in os.walk(case_dir):
        dirs.sort()
        for fn in sorted(files):
            if fn == name:
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, case_dir).replace("\\", "/")
            if rel == "report/report.sha256":
                continue
            try:
                lines.append(sha256_file(full) + " " + rel)
            except OSError as exc:
                # One unreadable file must not abort the whole manifest.
                print(f"WARNING: could not hash {rel}: {exc}", file=sys.stderr)
                lines.append("UNREADABLE_FILE_" + "0" * 48 + " " + rel)
    with open(os.path.join(case_dir, name), "w", encoding="utf-8") as f:
        if lines:
            f.write("\n".join(lines) + "\n")
    return len(lines)


def write_report_hash(case_dir):
    # Hash report/report.html and report/report.pdf into report/report.sha256.
    lines = []
    for name in ("report.html", "report.pdf"):
        rep = os.path.join(case_dir, "report", name)
        if os.path.exists(rep):
            lines.append(f"{sha256_file(rep)} {name}")
    if lines:
        with open(os.path.join(case_dir, "report", "report.sha256"), "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")


def verify_manifest(case_dir, name="manifest.sha256"):
    # Verify hashed files and detect modified, missing, or unexpected extra files.
    bad = []
    expected = set()
    with open(os.path.join(case_dir, name), encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            digest, rel = line.split(" ", 1)
            norm_rel = rel.replace("\\", "/")
            expected.add(norm_rel)
            target = os.path.join(case_dir, rel)
            if not os.path.exists(target) or sha256_file(target) != digest:
                bad.append(rel)

    for root, dirs, files in os.walk(case_dir):
        dirs.sort()
        for fn in sorted(files):
            if fn == name:
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, case_dir).replace("\\", "/")
            if rel in ("report/report.html", "report/report.pdf", "report/report.sha256") or rel in expected:
                continue
            bad.append(rel)

    # The report is created after the manifest, so it is protected by its own small hash file.
    rep_hash = os.path.join(case_dir, "report", "report.sha256")
    if os.path.exists(rep_hash):
        with open(rep_hash, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or " " not in line:
                    continue
                want, rname = line.split(" ", 1)
                rep = os.path.join(case_dir, "report", rname)
                rel_rep = f"report/{rname}"
                if (not os.path.exists(rep) or sha256_file(rep) != want) and rel_rep not in bad:
                    bad.append(rel_rep)
    return bad  # empty list means everything is intact


def main(argv=None):
    # Verify a Case_<ID> manifest from the command line and exit 0 if intact, 1 if tampered.
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("Usage: python -m modules.hashing <Case_ID_folder>")
        return 2
    case_dir = args[0]
    try:
        bad = verify_manifest(case_dir)
    except FileNotFoundError:
        print(f"[ERROR] manifest.sha256 not found in {case_dir}")
        return 1
    if bad:
        print(f"[TAMPERED] {len(bad)} file(s) modified or missing:")
        for rel in bad:
            print(f"  - {rel}")
        return 1
    print(f"[OK] All evidence files in {case_dir} verified intact.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
