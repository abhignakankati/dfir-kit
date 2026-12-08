import hashlib
import os


def sha256_file(path, chunk=1024 * 1024):
    # Compute and return the hex SHA-256 digest of a file in chunks.
    h = hashlib.sha256()
    with open(path, "rb") as f:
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
            lines.append(sha256_file(full) + " " + rel)
    with open(os.path.join(case_dir, name), "w", encoding="utf-8") as f:
        if lines:
            f.write("\n".join(lines) + "\n")
    return len(lines)


def verify_manifest(case_dir, name="manifest.sha256"):
    # Verify all files in manifest.sha256 and return a list of modified or missing paths.
    bad = []
    with open(os.path.join(case_dir, name), encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            digest, rel = line.split(" ", 1)
            target = os.path.join(case_dir, rel)
            if not os.path.exists(target) or sha256_file(target) != digest:
                bad.append(rel)
    return bad  # empty list means everything is intact