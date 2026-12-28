import csv
import hashlib
import ipaddress
import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_IOC_DIR = ROOT_DIR / "iocs"

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_IP_EXTRACT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_EXTRACT_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_DOMAIN_EXTRACT_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b")


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(blk)
    return h.hexdigest().lower()


def _is_expired(expiry_str):
    if not expiry_str:
        return False
    try:
        dt = datetime.fromisoformat(str(expiry_str).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt < datetime.now(timezone.utc)
    except ValueError:
        return False


def _normalize_indicator(kind, raw):
    s = str(raw or "").strip()
    if not s or s.startswith("#"):
        return None
    if kind == "sha256":
        return s.lower() if _SHA256_RE.match(s) else None
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(s))
        except ValueError:
            return None
    if kind == "domain":
        d = s.lower().rstrip(".")
        return d if _DOMAIN_EXTRACT_RE.fullmatch(d) else None
    if kind == "url":
        return s.lower() if s.lower().startswith(("http://", "https://")) else None
    return None


def load_ioc_feed(ioc_dir=DEFAULT_IOC_DIR):
    # Load and deduplicate offline SHA-256, IP, domain, and URL IOCs from ioc_dir.
    base = Path(ioc_dir) if ioc_dir else DEFAULT_IOC_DIR
    store = {"sha256": {}, "ip": {}, "domain": {}, "url": {}}
    stats = {"ioc_dir": str(base), "available": base.is_dir(), "loaded": 0, "expired_skipped": 0, "invalid_skipped": 0}
    if not base.is_dir():
        return store, stats

    def _add(kind, val, meta):
        if _is_expired(meta.get("expiry")):
            stats["expired_skipped"] += 1
            return
        norm = _normalize_indicator(kind, val)
        if not norm:
            stats["invalid_skipped"] += 1
            return
        if norm not in store[kind]:
            store[kind][norm] = meta
            stats["loaded"] += 1

    for fp in sorted(base.rglob("*")):
        if not fp.is_file():
            continue
        name = fp.name.lower()
        try:
            if fp.suffix.lower() == ".json":
                items = json.loads(fp.read_text(encoding="utf-8"))
                for entry in (items if isinstance(items, list) else []):
                    if isinstance(entry, dict):
                        _add(
                            str(entry.get("type", "")).lower(),
                            entry.get("value"),
                            {
                                "source": entry.get("source", fp.name),
                                "confidence": entry.get("confidence", "medium"),
                                "last_seen": entry.get("last_seen", ""),
                                "expiry": entry.get("expiry", ""),
                                "note": entry.get("note", ""),
                            },
                        )
            elif fp.suffix.lower() == ".csv":
                with fp.open(encoding="utf-8", errors="replace", newline="") as f:
                    for row in csv.DictReader(f):
                        _add(
                            str(row.get("type", "")).lower(),
                            row.get("value"),
                            {
                                "source": row.get("source", fp.name),
                                "confidence": row.get("confidence", "medium"),
                                "last_seen": row.get("last_seen", ""),
                                "expiry": row.get("expiry", ""),
                                "note": row.get("note", ""),
                            },
                        )
            elif fp.suffix.lower() == ".txt":
                kind = (
                    "sha256" if "hash" in name or "sha" in name
                    else ("ip" if "ip" in name else ("url" if "url" in name else ("domain" if "domain" in name else "")))
                )
                if not kind:
                    continue
                for line in fp.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    _add(kind, s.split()[0], {"source": fp.name, "confidence": "medium", "last_seen": "", "expiry": "", "note": ""})
        except Exception as exc:
            logging.warning("Skipping unreadable IOC file %s: %s", fp.name, exc)

    return store, stats


def scan_iocs(case_dir, ioc_dir=DEFAULT_IOC_DIR):
    # Correlate local offline IOC indicators against acquired artifacts and logs.
    store, stats = load_ioc_feed(ioc_dir)
    findings = []
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if stats["loaded"] == 0:
        logging.info("IOC scan skipped: no active offline IOC indicators in %s", stats["ioc_dir"])
    else:
        seen = set()
        # 1. File SHA-256 matching on artifacts/
        art_dir = os.path.join(case_dir, "artifacts")
        if store["sha256"] and os.path.isdir(art_dir):
            for root, dirs, files in os.walk(art_dir):
                dirs.sort()
                for fn in sorted(files):
                    full = os.path.join(root, fn)
                    if os.path.islink(full):
                        continue
                    rel = os.path.relpath(full, case_dir).replace("\\", "/")
                    try:
                        if os.path.getsize(full) > 256 * 1024 * 1024:
                            continue
                        digest = _sha256_file(full)
                    except OSError:
                        continue
                    if digest in store["sha256"] and (digest, rel) not in seen:
                        seen.add((digest, rel))
                        meta = store["sha256"][digest]
                        findings.append(
                            {
                                "id": f"IOC-{len(findings) + 1:04d}",
                                "source": "ioc",
                                "timestamp": ts,
                                "severity": "High",
                                "confidence": meta.get("confidence", "high"),
                                "classification": "ioc_hash_match",
                                "title": f"IOC hash match: {fn}",
                                "description": f"SHA-256 {digest} matched offline IOC source {meta.get('source')}",
                                "artifact_path": rel,
                                "ioc_type": "sha256",
                                "ioc_value": digest,
                                "ioc_metadata": meta,
                            }
                        )

        # 2. Network/string IOC matching across volatile outputs and findings JSONs
        if store["ip"] or store["domain"] or store["url"]:
            text_targets = []
            vol_dir = os.path.join(case_dir, "volatile")
            if os.path.isdir(vol_dir):
                for fn in sorted(os.listdir(vol_dir)):
                    p = os.path.join(vol_dir, fn)
                    if os.path.isfile(p):
                        text_targets.append((f"volatile/{fn}", p))
            fdir = os.path.join(case_dir, "findings")
            for fn in ("events.json", "sigma.json", "persistence.json"):
                p = os.path.join(fdir, fn)
                if os.path.isfile(p):
                    text_targets.append((f"findings/{fn}", p))

            for rel, p in text_targets:
                try:
                    content = open(p, encoding="utf-8", errors="replace").read()
                except OSError:
                    continue
                for ip in set(_IP_EXTRACT_RE.findall(content)):
                    if ip in store["ip"] and ("ip", ip, rel) not in seen:
                        seen.add(("ip", ip, rel))
                        meta = store["ip"][ip]
                        findings.append(
                            {
                                "id": f"IOC-{len(findings) + 1:04d}",
                                "source": "ioc",
                                "timestamp": ts,
                                "severity": "High",
                                "confidence": meta.get("confidence", "medium"),
                                "classification": "ioc_network_match",
                                "title": f"IOC IP match: {ip}",
                                "description": f"IP {ip} matched offline IOC source {meta.get('source')}",
                                "artifact_path": rel,
                                "ioc_type": "ip",
                                "ioc_value": ip,
                                "ioc_metadata": meta,
                            }
                        )
                for url in set(_URL_EXTRACT_RE.findall(content)):
                    ulow = url.lower()
                    if ulow in store["url"] and ("url", ulow, rel) not in seen:
                        seen.add(("url", ulow, rel))
                        meta = store["url"][ulow]
                        findings.append(
                            {
                                "id": f"IOC-{len(findings) + 1:04d}",
                                "source": "ioc",
                                "timestamp": ts,
                                "severity": "High",
                                "confidence": meta.get("confidence", "medium"),
                                "classification": "ioc_network_match",
                                "title": f"IOC URL match: {url[:80]}",
                                "description": f"URL matched offline IOC source {meta.get('source')}",
                                "artifact_path": rel,
                                "ioc_type": "url",
                                "ioc_value": ulow,
                                "ioc_metadata": meta,
                            }
                        )
                if store["domain"]:
                    for dom in set(_DOMAIN_EXTRACT_RE.findall(content.lower())):
                        if dom in store["domain"] and ("domain", dom, rel) not in seen:
                            seen.add(("domain", dom, rel))
                            meta = store["domain"][dom]
                            findings.append(
                                {
                                    "id": f"IOC-{len(findings) + 1:04d}",
                                    "source": "ioc",
                                    "timestamp": ts,
                                    "severity": "Medium",
                                    "confidence": meta.get("confidence", "medium"),
                                    "classification": "ioc_network_match",
                                    "title": f"IOC domain match: {dom}",
                                    "description": f"Domain {dom} matched offline IOC source {meta.get('source')}",
                                    "artifact_path": rel,
                                    "ioc_type": "domain",
                                    "ioc_value": dom,
                                    "ioc_metadata": meta,
                                }
                            )

    findings_dir = os.path.join(case_dir, "findings")
    os.makedirs(findings_dir, exist_ok=True)
    with open(os.path.join(findings_dir, "ioc.json"), "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)
    return findings
