import hashlib
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import yara as _yara_mod


def _yara():
    # Resolve yara dynamically so monkeypatched sys.modules['yara'] never leaks after teardown.
    return sys.modules.get("yara", _yara_mod)

ROOT_DIR = Path(__file__).resolve().parent.parent
CACHE_ROOT = ROOT_DIR / "rule_validation" / ".yara_cache"
EXTENSIONS = (".yar", ".yara", ".rule")
LOKI_EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
COMMON_HELPER_REL = "yara_rules/community/malware/000_common_rules.yar"
BATCH_SIZE = 200
DEFAULT_MAX_FILE_SIZE = 512 * 1024 * 1024  # 512 MB cap for non-memory files
LARGE_FILE_BYTES = 256 * 1024 * 1024

_EXT_VAR_RE = re.compile(r'undefined identifier "(filename|filepath|extension|filetype|owner)"')
_IN_MEMORY_CACHE = {}


def _supports_advanced_yara():
    # Return True when real yara-python (supporting filepaths/save/load) is loaded, not a minimal mock.
    y = _yara()
    return hasattr(y, "__version__") and hasattr(y, "load")


def _repo_of(rel_path):
    # Identify source repository name from a path relative to project root.
    parts = Path(rel_path).parts
    if len(parts) >= 3 and parts[0] == "yara_rules":
        return parts[1]
    return "local"


def _is_index_file(path):
    # Return True for Yara-Rules index wrapper files so standalone rules are not compiled twice.
    p = Path(path)
    name = p.name.lower()
    return "community" in p.parts and (
        name == "index.yar" or name == "index_w_mobile.yar" or name.endswith("_index.yar")
    )


def _is_excluded_policy_file(rel_path):
    # Exclude disabled community/utils helpers, deprecated rules, and non-Windows mobile rules.
    parts_low = [x.lower() for x in Path(rel_path).parts]
    if "community" in parts_low and ("utils" in parts_low or "deprecated" in parts_low or "mobile_malware" in parts_low):
        return True
    return False


def _collect_rule_files(rules_path, include_policy_filtered=False):
    # Return sorted .yar/.yara/.rule paths from a single file or a directory tree.
    if os.path.isfile(rules_path):
        return [rules_path]
    if os.path.isdir(rules_path):
        found = []
        for root, dirs, files in os.walk(rules_path):
            dirs.sort()
            for fn in sorted(files):
                if not fn.lower().endswith(EXTENSIONS):
                    continue
                full = os.path.join(root, fn)
                if os.path.islink(full):
                    continue
                if not include_policy_filtered:
                    try:
                        rel = os.path.relpath(full, ROOT_DIR).replace("\\", "/")
                    except ValueError:
                        rel = full.replace("\\", "/")
                    if _is_index_file(rel) or _is_excluded_policy_file(rel):
                        continue
                found.append(full)
        return found
    return []


def _rel_to_root(path):
    # Return POSIX path relative to project root when possible.
    try:
        return os.path.relpath(os.path.abspath(path), ROOT_DIR).replace("\\", "/")
    except ValueError:
        return os.path.abspath(path).replace("\\", "/")


def _cache_fingerprint(rule_files):
    # Compute a deterministic cache key from YARA version and rule file metadata.
    h = hashlib.sha256()
    h.update(str(getattr(_yara(), "__version__", "unknown")).encode("utf-8"))
    for rf in rule_files:
        try:
            st = os.stat(rf)
            h.update(f"{_rel_to_root(rf)}|{st.st_size}|{st.st_mtime_ns}\n".encode("utf-8"))
        except OSError:
            h.update(f"{rf}|missing\n".encode("utf-8"))
    return h.hexdigest()[:24]


def _load_quarantine_set(rules_path):
    # Load documented quarantined file paths when scanning the main yara_rules directory.
    qpath = ROOT_DIR / "rule_validation" / "quarantined_rules.json"
    try:
        if os.path.realpath(rules_path) != os.path.realpath(ROOT_DIR / "yara_rules") or not qpath.exists():
            return set()
        data = json.loads(qpath.read_text(encoding="utf-8"))
        return {item["file"] for item in data if isinstance(item, dict) and "file" in item}
    except Exception:
        return set()


def _compile_bulk_sources(items, use_externals=False):
    # Bulk-compile (ns, fp, src) tuples via sources dict; isolate any failing file on error.
    y = _yara()
    if not items:
        return None, [], []
    kwargs = {"externals": LOKI_EXTERNALS} if use_externals else {}
    srcs = {ns: src for ns, _fp, src in items}
    try:
        return y.compile(sources=srcs, includes=False, **kwargs), [], []
    except Exception:
        pass

    good = {}
    need_externals = []
    need_helper = []
    failed = []
    for ns, fp, src in items:
        try:
            y.compile(source=src, **kwargs)
            good[ns] = src
        except Exception as exc:
            err = str(exc)
            if not use_externals and _EXT_VAR_RE.search(err):
                need_externals.append((ns, fp, src))
            elif "community/malware/" in fp.replace("\\", "/") and "undefined identifier" in err:
                need_helper.append((ns, fp, src))
            else:
                failed.append((fp, err))

    compiled = y.compile(sources=good, includes=False, **kwargs) if good else None
    return compiled, need_externals + need_helper, failed


def _load_or_compile_rules(rules_path, use_cache=True):
    # Compile or load cached bulk YARA bundles; preserve minimal-mock compatibility for unit tests.
    y = _yara()
    all_files = _collect_rule_files(rules_path)
    if not all_files:
        raise FileNotFoundError(f"No valid YARA rules found at {rules_path}")

    quarantine_set = _load_quarantine_set(rules_path)
    rule_files = [rf for rf in all_files if _rel_to_root(rf) not in quarantine_set]
    if not rule_files:
        raise FileNotFoundError(f"All YARA rules under {rules_path} are quarantined")

    # Compatibility path for minimal mocked yara modules in unit tests or small single-file scans.
    if not _supports_advanced_yara() or len(rule_files) == 1:
        compiled = []
        failed = []
        for rf in rule_files:
            try:
                compiled.append((rf, False, y.compile(filepath=rf)))
            except Exception as exc:
                logging.warning("Skipping YARA rule file %s: %s", rf, exc)
                failed.append((rf, str(exc)))
        if not compiled:
            raise FileNotFoundError(f"No valid YARA rules compiled from {rules_path}")
        rule_count = sum(sum(1 for _ in r) for _, _, r in compiled if hasattr(r, "__iter__"))
        return compiled, failed, rule_count or len(compiled)

    key = _cache_fingerprint(rule_files)
    if use_cache and key in _IN_MEMORY_CACHE:
        return _IN_MEMORY_CACHE[key]

    cache_dir = CACHE_ROOT / key
    meta_file = cache_dir / "meta.json"
    if use_cache and meta_file.exists():
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            batches = []
            for entry in meta.get("batches", []):
                yarc = cache_dir / entry["file"]
                batches.append((entry["file"], bool(entry["uses_externals"]), y.load(str(yarc))))
            result = (batches, meta.get("failed", []), meta.get("rule_count", 0))
            _IN_MEMORY_CACHE[key] = result
            return result
        except Exception as exc:
            logging.warning("Reloading YARA cache failed (%s); recompiling.", exc)

    helper_path = ROOT_DIR / COMMON_HELPER_REL
    helper_src = helper_path.read_text(encoding="utf-8", errors="replace") if helper_path.exists() else ""

    # Pre-route known recovered files from validation_report.json when available to skip retries.
    ext_known, helper_known = set(), set()
    val_rep = ROOT_DIR / "rule_validation" / "validation_report.json"
    if quarantine_set and val_rep.exists():
        try:
            vr = json.loads(val_rep.read_text(encoding="utf-8"))
            ext_known = {x["file"] for x in vr.get("recovered_with_externals", [])}
            helper_known = {x["file"] for x in vr.get("recovered_with_helper", [])}
        except Exception:
            pass

    std_items, ext_items = [], []
    for rf in rule_files:
        rel = _rel_to_root(rf)
        ns = f"{_repo_of(rel)}|{rel}"
        txt = Path(rf).read_text(encoding="utf-8", errors="replace")
        if rel in ext_known:
            ext_items.append((ns, rf, txt))
        elif rel in helper_known and helper_src:
            std_items.append((ns, rf, helper_src + "\n" + txt))
        else:
            std_items.append((ns, rf, txt))

    batches = []
    failed = []
    main_rules, deferred, main_failed = _compile_bulk_sources(std_items, use_externals=False)
    failed.extend(main_failed)

    extra_std = []
    for ns, fp, txt in deferred:
        if "community/malware/" in fp.replace("\\", "/") and helper_src:
            extra_std.append((ns, fp, helper_src + "\n" + txt))
        else:
            ext_items.append((ns, fp, txt))

    if extra_std:
        extra_rules, still_def, extra_failed = _compile_bulk_sources(extra_std, use_externals=False)
        failed.extend(extra_failed)
        for ns, fp, _txt in still_def:
            failed.append((fp, "Unresolved dependency in YARA rule"))
        if extra_rules is not None:
            batches.append(("helper_bulk.yarc", False, extra_rules))

    if main_rules is not None:
        batches.insert(0, ("main_bulk.yarc", False, main_rules))

    if ext_items:
        ext_rules, ext_def, ext_failed = _compile_bulk_sources(ext_items, use_externals=True)
        failed.extend(ext_failed)
        for _ns, fp, _txt in ext_def:
            failed.append((fp, "Unsupported external variable or syntax"))
        if ext_rules is not None:
            batches.append(("ext_bulk.yarc", True, ext_rules))

    for fp, err in failed:
        logging.warning("Skipping invalid/unsupported YARA rule %s: %s", _rel_to_root(fp), err)

    if not batches:
        raise FileNotFoundError(f"No valid YARA rules compiled from {rules_path}")

    rule_count = sum(sum(1 for _ in rb) for _, _, rb in batches)

    if use_cache:
        try:
            cache_dir.mkdir(parents=True, exist_ok=True)
            saved_meta = []
            for fname, uses_ext, rb in batches:
                rb.save(str(cache_dir / fname))
                saved_meta.append({"file": fname, "uses_externals": uses_ext})
            meta_file.write_text(
                json.dumps(
                    {
                        "yara_version": y.__version__,
                        "rule_count": rule_count,
                        "failed": [[_rel_to_root(fp), err] for fp, err in failed],
                        "batches": saved_meta,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        except Exception as exc:
            logging.warning("Could not write YARA cache: %s", exc)

    result = (batches, failed, rule_count)
    if use_cache:
        _IN_MEMORY_CACHE[key] = result
    return result


def _infer_base_dir(target, case_dir=None):
    # Determine base directory for clean case-relative artifact_path values.
    if case_dir:
        return os.path.abspath(case_dir)
    abs_target = os.path.abspath(target)
    if os.path.basename(abs_target).lower() in ("artifacts", "memory"):
        return os.path.dirname(abs_target)
    return abs_target


def _infer_scan_context(target, case_dir=None):
    # Classify scan target as memory, artifact, or extra_dir.
    base_name = os.path.basename(os.path.abspath(target)).lower()
    if base_name == "memory":
        return "memory"
    if base_name == "artifacts":
        return "artifact"
    return "extra_dir"


def _detect_file_type_and_sha256(path, size):
    # Safely inspect magic bytes for filetype and compute SHA-256 without executing the file.
    sha = ""
    ftype = os.path.splitext(path)[1].lstrip(".").upper() or "DATA"
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            head = f.read(1024 * 1024)
            if head:
                h.update(head)
                if head.startswith(b"MZ"):
                    ftype = "EXE"
                elif head.startswith(b"\x7fELF"):
                    ftype = "ELF"
                elif head.startswith(b"%PDF"):
                    ftype = "PDF"
                elif head.startswith(b"PK\x03\x04"):
                    ftype = "ZIP"
                elif head.startswith(b"\xd0\xcf\x11\xe0"):
                    ftype = "OLE"
                elif head.startswith(b"{\\rtf"):
                    ftype = "RTF"
                elif head.startswith(b"\xfe\xed\xfa\xce") or head.startswith(b"\xce\xfa\xed\xfe"):
                    ftype = "MACH-O"
            if size <= DEFAULT_MAX_FILE_SIZE:
                while True:
                    blk = f.read(1024 * 1024)
                    if not blk:
                        break
                    h.update(blk)
                sha = h.hexdigest()
    except OSError:
        sha = ""
    return ftype, sha


def _classify_severity_and_confidence(rule_name, meta, tags, rule_file):
    # Derive severity (Critical/High/Medium/Low) and confidence from rule metadata and provenance.
    rlow = rule_name.lower()
    if "eicar" in rlow:
        return "High", "high"

    meta = meta or {}
    sev_raw = meta.get("severity")
    score_raw = meta.get("score")
    if isinstance(sev_raw, int):
        if sev_raw >= 90:
            return "Critical", "high"
        if sev_raw >= 70:
            return "High", "high"
        if sev_raw >= 40:
            return "Medium", "medium"
        return "Low", "low"
    if isinstance(sev_raw, str):
        s = sev_raw.strip().lower()
        if s == "critical":
            return "Critical", "high"
        if s == "high":
            return "High", "high"
        if s == "medium":
            return "Medium", "medium"
        if s in ("low", "informational", "info"):
            return "Low", "low"

    if isinstance(score_raw, int):
        if score_raw >= 85:
            return "Critical", "high"
        if score_raw >= 70:
            return "High", "high"
        if score_raw >= 50:
            return "Medium", "medium"
        return "Low", "low"

    rf_low = str(rule_file).lower()
    if any(k in rlow or k in rf_low for k in ("ransom", "apt_", "exploit", "backdoor", "webshell", "wshell", "mimikatz", "cobalt", "sliver")):
        return "High", "high"
    if rlow.startswith(("susp_", "gen_", "hacktool", "pua_")):
        return "Medium", "medium"
    if any(k in rf_low for k in ("antidebug", "capabilities", "crypto")):
        return "Low", "low"
    return "Medium", "medium"


def _extract_matched_strings(match, limit=5):
    # Extract bounded, safely printable string-match excerpts from a yara.Match object.
    out = []
    for sm in getattr(match, "strings", []) or []:
        ident = getattr(sm, "identifier", "")
        instances = getattr(sm, "instances", []) or []
        if instances:
            inst = instances[0]
            raw = getattr(inst, "matched_data", b"")[:48]
            excerpt = raw.decode("ascii", errors="replace")
            excerpt = "".join(ch if 32 <= ord(ch) <= 126 else "." for ch in excerpt)
            out.append({"identifier": ident, "offset": getattr(inst, "offset", 0), "excerpt": excerpt})
        elif ident:
            out.append({"identifier": ident})
        if len(out) >= limit:
            break
    return out


def _is_within_dir(path, root_dir):
    # Ensure resolved path stays strictly inside resolved root_dir.
    try:
        return os.path.commonpath([os.path.realpath(path), os.path.realpath(root_dir)]) == os.path.realpath(root_dir)
    except ValueError:
        return False


def scan_folder(
    rules_file,
    target,
    out_json,
    case_dir=None,
    max_file_size=DEFAULT_MAX_FILE_SIZE,
    use_cache=True,
):
    # Scan target files with vetted YARA rule(s), enrich findings, and write JSON output.
    t0 = time.perf_counter()
    batches, failed_rules, rule_count = _load_or_compile_rules(rules_file, use_cache=use_cache)
    base_dir = _infer_base_dir(target, case_dir)
    scan_context = _infer_scan_context(target, case_dir)
    scan_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    findings = []
    seen_hits = set()
    files_scanned = 0
    files_skipped = 0
    bytes_scanned = 0

    candidates = []
    if os.path.isfile(target) and not os.path.islink(target):
        candidates.append(target)
    elif os.path.isdir(target):
        for root, dirs, files in os.walk(target):
            dirs.sort()
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            for fn in sorted(files):
                p = os.path.join(root, fn)
                if os.path.islink(p) or not _is_within_dir(p, target):
                    files_skipped += 1
                    continue
                candidates.append(p)

    for path in candidates:
        rel = os.path.relpath(path, base_dir).replace("\\", "/")
        try:
            size = os.path.getsize(path)
        except OSError as exc:
            logging.warning("YARA scan skipped %s: %s", rel, exc)
            files_skipped += 1
            continue

        if scan_context != "memory" and max_file_size is not None and size > max_file_size:
            logging.warning("YARA scan skipped %s: size %d exceeds limit %d", rel, size, max_file_size)
            files_skipped += 1
            continue

        timeout = 3600 if (scan_context == "memory" or size > LARGE_FILE_BYTES) else 120
        ftype, sha = _detect_file_type_and_sha256(path, size)
        owner = ""
        if os.name != "nt":
            try:
                import pwd
                owner = pwd.getpwuid(os.stat(path).st_uid).pw_name
            except Exception:
                owner = ""
        file_externals = {
            "filename": os.path.basename(path),
            "filepath": path.replace("\\", "/"),
            "extension": os.path.splitext(path)[1].lower(),
            "filetype": ftype,
            "owner": owner,
        }

        file_ok = False
        for label, uses_ext, rules in batches:
            try:
                if uses_ext:
                    matches = rules.match(path, timeout=timeout, externals=file_externals)
                else:
                    matches = rules.match(path, timeout=timeout)
                file_ok = True
            except Exception as exc:
                logging.warning("YARA scan skipped %s: %s", rel, exc)
                break

            for m in matches:
                ns = getattr(m, "namespace", "default") or "default"
                if "|" in ns:
                    rule_source, rule_file_rel = ns.split("|", 1)
                else:
                    rule_source = _repo_of(_rel_to_root(label)) if os.path.exists(str(label)) else "local"
                    rule_file_rel = _rel_to_root(label) if os.path.exists(str(label)) else str(label)

                dedup_key = (rel, m.rule, rule_file_rel)
                if dedup_key in seen_hits:
                    continue
                seen_hits.add(dedup_key)

                meta = dict(getattr(m, "meta", {}) or {})
                tags = list(getattr(m, "tags", []) or [])
                sev, conf = _classify_severity_and_confidence(m.rule, meta, tags, rule_file_rel)
                desc = meta.get("description") or meta.get("threat_name") or f"File matches rule {m.rule}"
                matched_strings = _extract_matched_strings(m)

                rec = (
                    "Harmless EICAR test signature matched; confirm whether placed by authorized testing."
                    if "eicar" in m.rule.lower()
                    else (
                        "Corroborate with EVTX, persistence, and hash reputation before containment; do not rely on a single generic YARA hit alone."
                        if conf != "high"
                        else "Quarantine/isolate the artifact copy, verify SHA-256 hash, and check related execution/persistence telemetry."
                    )
                )

                findings.append(
                    {
                        "id": f"YARA-{len(findings) + 1:04d}",
                        "source": "yara",
                        "timestamp": scan_ts,
                        "severity": sev,
                        "confidence": conf,
                        "title": "YARA rule matched: " + m.rule,
                        "description": str(desc),
                        "artifact_path": rel,
                        "rule_name": m.rule,
                        "namespace": ns,
                        "rule_source": rule_source,
                        "rule_file": rule_file_rel,
                        "tags": tags,
                        "metadata": {k: v for k, v in meta.items() if isinstance(v, (str, int, float, bool))},
                        "sha256": sha,
                        "file_size": size,
                        "file_type": ftype,
                        "matched_strings": matched_strings,
                        "scan_context": scan_context,
                        "recommendation": rec,
                    }
                )
        if file_ok:
            files_scanned += 1
            bytes_scanned += size
        else:
            files_skipped += 1

    elapsed = round(time.perf_counter() - t0, 3)
    logging.info(
        "YARA scan [%s]: rules=%d failed_rule_files=%d scanned=%d skipped=%d bytes=%d matches=%d duration=%.3fs",
        scan_context,
        rule_count,
        len(failed_rules),
        files_scanned,
        files_skipped,
        bytes_scanned,
        len(findings),
        elapsed,
    )

    out_dir = os.path.dirname(os.path.abspath(out_json))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)
    return findings


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Bulk YARA rule compiler and folder scanner")
    ap.add_argument("target", nargs="?", help="File or folder to scan (if omitted, verifies bulk rule compilation)")
    ap.add_argument("--rules", default=str(ROOT_DIR / "yara_rules"), help="Rule file or directory")
    ap.add_argument("--out", default="yara_scan_results.json", help="Output JSON path")
    args = ap.parse_args()

    batches, failed, count = _load_or_compile_rules(args.rules)
    print(f"Bulk YARA ready: {count} rules in {len(batches)} bundle(s), {len(failed)} failed/skipped.")
    if args.target:
        hits = scan_folder(args.rules, args.target, args.out)
        print(f"Scanned {args.target}: {len(hits)} match(es) written to {args.out}")
