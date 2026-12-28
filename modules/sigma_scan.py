import base64
import ipaddress
import json
import logging
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import yaml
from Evtx.Evtx import Evtx

ROOT_DIR = Path(__file__).resolve().parent.parent
SIGMA_DIR = ROOT_DIR / "sigma_rules"
NS_URI = "http://schemas.microsoft.com/win/2004/08/events/event"
NS = {"e": NS_URI}

SUPPORTED_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "all",
    "re",
    "windash",
    "cidr",
    "i",
    "cased",
    "base64offset",
    "fieldref",
}

SUPPORTED_CATEGORIES = {
    "process_creation",
    "ps_script",
    "ps_module",
    "ps_classic_start",
    "registry_set",
    "registry_event",
    "registry_add",
    "registry_delete",
    "file_event",
    "file_access",
    "file_delete",
    "image_load",
    "network_connection",
    "dns_query",
    "pipe_created",
    "create_remote_thread",
    "process_access",
    "driver_load",
}

SUPPORTED_SERVICES = {
    "security",
    "system",
    "application",
    "powershell",
    "powershell-classic",
    "sysmon",
    "windefend",
    "taskscheduler",
    "wmi",
    "bits-client",
    "firewall-as",
    "terminalservices-localsessionmanager",
}

LEVEL_MAP = {
    "critical": ("Critical", "high"),
    "high": ("High", "high"),
    "medium": ("Medium", "medium"),
    "low": ("Low", "low"),
    "informational": ("Low", "low"),
}

_ACTIVE_RULE_SUBDIRS = (
    "rules/windows",
    "rules-emerging-threats/windows",
    "rules-threat-hunting/windows",
)


class UnsupportedSigmaRule(Exception):
    # Raised when a Sigma rule uses an unsupported logsource, modifier, or condition.
    pass


def _local_tag(tag):
    return tag.split("}", 1)[1] if "}" in tag else tag


def _normalize_utc(ts):
    if not ts:
        return ""
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return str(ts)


def _base64_offset_variants(value):
    # Generate the three Sigma base64 offset variants for ASCII text.
    raw = str(value).encode("utf-8", errors="ignore")
    variants = []
    for offset in (0, 1, 2):
        padded = (b"\x00" * offset) + raw
        b64 = base64.b64encode(padded).decode("ascii")
        start_trim = {0: 0, 1: 2, 2: 3}[offset]
        end_trim = len(b64) - (b64.count("="))
        if offset == 0:
            variants.append(b64.rstrip("="))
        else:
            variants.append(b64[start_trim:end_trim])
    return [v for v in variants if v]


def _wildcard_to_regex(pattern, match_mode="exact", case_sensitive=False):
    # Convert Sigma wildcard pattern (* and ?) into a compiled regular expression.
    s = str(pattern)
    out = []
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s) and s[i + 1] in ("*", "?"):
            out.append(re.escape(s[i + 1]))
            i += 2
        elif ch == "*":
            out.append(".*")
            i += 1
        elif ch == "?":
            out.append(".")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    body = "".join(out)
    if match_mode == "startswith":
        regex = f"^{body}"
    elif match_mode == "endswith":
        regex = f"{body}$"
    elif match_mode == "contains":
        regex = body
    else:
        regex = f"^{body}$"
    flags = re.DOTALL if case_sensitive else (re.IGNORECASE | re.DOTALL)
    return re.compile(regex, flags)


def _windash_variants(pattern):
    # Expand leading/whitespace '-' or '/' CLI flag prefixes per Sigma windash modifier.
    s = str(pattern)
    if "-" not in s and "/" not in s:
        return [s]
    alt_dash = re.sub(r"(^|\s)-([A-Za-z0-9])", r"\1/\2", s)
    alt_slash = re.sub(r"(^|\s)/([A-Za-z0-9])", r"\1-\2", s)
    return list(dict.fromkeys([s, alt_dash, alt_slash]))


def _match_scalar(event_val, expected, modifiers, event_dict):
    # Match a single Sigma expected value against event_val using Sigma modifiers.
    if expected is None:
        return event_val is None
    if event_val is None:
        return False

    case_sensitive = "cased" in modifiers
    if "fieldref" in modifiers:
        ref_key = str(expected)
        if ref_key not in event_dict or event_dict[ref_key] is None:
            return False
        expected = event_dict[ref_key]

    if "cidr" in modifiers:
        try:
            net = ipaddress.ip_network(str(expected), strict=False)
            addr = ipaddress.ip_address(str(event_val).strip())
            return addr in net
        except ValueError:
            return False

    if "re" in modifiers:
        flags = re.DOTALL if ("i" not in modifiers and case_sensitive) else (re.IGNORECASE | re.DOTALL)
        try:
            return re.search(str(expected), str(event_val), flags) is not None
        except re.error as exc:
            raise UnsupportedSigmaRule(f"Invalid regex '{expected}': {exc}")

    mode = "exact"
    if "contains" in modifiers:
        mode = "contains"
    elif "startswith" in modifiers:
        mode = "startswith"
    elif "endswith" in modifiers:
        mode = "endswith"

    candidates = [expected]
    if "base64offset" in modifiers:
        candidates = _base64_offset_variants(expected)
        mode = "contains"
    elif "windash" in modifiers:
        candidates = _windash_variants(expected)

    ev_str = str(event_val)
    for cand in candidates:
        if isinstance(cand, (int, float)) and not isinstance(cand, bool) and mode == "exact":
            if str(cand) == ev_str.strip():
                return True
        if mode == "contains" and "*" not in str(cand) and "?" not in str(cand):
            if case_sensitive:
                if str(cand) in ev_str:
                    return True
            elif str(cand).lower() in ev_str.lower():
                return True
        elif mode == "startswith" and "*" not in str(cand) and "?" not in str(cand):
            if case_sensitive:
                if ev_str.startswith(str(cand)):
                    return True
            elif ev_str.lower().startswith(str(cand).lower()):
                return True
        elif mode == "endswith" and "*" not in str(cand) and "?" not in str(cand):
            if case_sensitive:
                if ev_str.endswith(str(cand)):
                    return True
            elif ev_str.lower().endswith(str(cand).lower()):
                return True
        else:
            if _wildcard_to_regex(cand, match_mode=mode, case_sensitive=case_sensitive).search(ev_str):
                return True
    return False


def _match_field(event_dict, field_spec, expected_val):
    # Evaluate a single Sigma field specification (e.g. 'CommandLine|contains|all').
    parts = str(field_spec).split("|")
    field_name = parts[0]
    mods = set(parts[1:])
    unknown = mods - SUPPORTED_MODIFIERS
    if unknown:
        raise UnsupportedSigmaRule(f"Unsupported modifier(s): {', '.join(sorted(unknown))}")

    ev_val = event_dict.get(field_name)
    require_all = "all" in mods

    if isinstance(expected_val, list):
        if not expected_val:
            return False
        if require_all:
            return all(_match_scalar(ev_val, item, mods, event_dict) for item in expected_val)
        return any(_match_scalar(ev_val, item, mods, event_dict) for item in expected_val)
    return _match_scalar(ev_val, expected_val, mods, event_dict)


def _match_selection(selection, event_dict):
    # Evaluate a Sigma selection block (dict, list of dicts, or list of keyword strings).
    if isinstance(selection, dict):
        return all(_match_field(event_dict, k, v) for k, v in selection.items())
    if isinstance(selection, list):
        if not selection:
            return False
        if all(isinstance(x, dict) for x in selection):
            return any(_match_selection(sub, event_dict) for sub in selection)
        # Keyword list: match if any string occurs in raw event field values.
        blob = " ".join(str(v) for v in event_dict.values() if v is not None)
        return any(_match_scalar(blob, kw, {"contains"}, event_dict) for kw in selection)
    return False


def _tokenize_condition(cond_str):
    # Tokenize a Sigma detection condition expression into operators, parens, and identifiers.
    if "|" in cond_str:
        raise UnsupportedSigmaRule("Aggregation/pipe conditions are not supported")
    raw_tokens = re.findall(r"\(|\)|[^\s()]+", cond_str)
    tokens = []
    i = 0
    while i < len(raw_tokens):
        tok = raw_tokens[i]
        low = tok.lower()
        if low in ("1", "all") and i + 2 < len(raw_tokens) and raw_tokens[i + 1].lower() == "of":
            tokens.append(("QUANT", (low, raw_tokens[i + 2])))
            i += 3
        elif low in ("and", "or", "not", "(", ")"):
            tokens.append((low.upper(), low))
            i += 1
        else:
            tokens.append(("IDENT", tok))
            i += 1
    return tokens


def validate_sigma_rule(doc):
    # Check whether a parsed Sigma YAML dict is supported for execution; raise UnsupportedSigmaRule otherwise.
    if not isinstance(doc, dict):
        raise UnsupportedSigmaRule("Rule is not a YAML mapping")
    ls = doc.get("logsource") or {}
    if not isinstance(ls, dict):
        raise UnsupportedSigmaRule("Missing or invalid logsource")
    product = (ls.get("product") or "").lower()
    category = (ls.get("category") or "").lower()
    service = (ls.get("service") or "").lower()
    if product != "windows":
        raise UnsupportedSigmaRule(f"Unsupported product '{product or 'none'}'")
    if category and category not in SUPPORTED_CATEGORIES:
        raise UnsupportedSigmaRule(f"Unsupported logsource category '{category}'")
    if service and service not in SUPPORTED_SERVICES:
        raise UnsupportedSigmaRule(f"Unsupported logsource service '{service}'")
    if not category and not service:
        raise UnsupportedSigmaRule("Logsource defines neither category nor service")

    det = doc.get("detection") or {}
    if not isinstance(det, dict) or "condition" not in det:
        raise UnsupportedSigmaRule("Missing detection/condition")
    cond = det.get("condition")
    if isinstance(cond, list):
        raise UnsupportedSigmaRule("Multi-condition lists are not supported")

    # Validate modifiers and condition syntax upfront.
    def _check_sel(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                mods = set(str(k).split("|")[1:])
                unknown = mods - SUPPORTED_MODIFIERS
                if unknown:
                    raise UnsupportedSigmaRule(f"Unsupported modifier(s): {', '.join(sorted(unknown))}")
                if isinstance(v, (dict, list)):
                    _check_sel(v)
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, (dict, list)):
                    _check_sel(item)

    for k, v in det.items():
        if k not in ("condition", "timeframe"):
            _check_sel(v)

    tokens = _tokenize_condition(str(cond))
    sel_names = {k for k in det if k not in ("condition", "timeframe")}
    for kind, val in tokens:
        if kind == "IDENT" and val not in sel_names:
            raise UnsupportedSigmaRule(f"Unknown condition identifier '{val}'")
        if kind == "QUANT":
            _q, pat = val
            if pat != "them" and not any(re.fullmatch(pat.replace("*", ".*"), s) for s in sel_names):
                raise UnsupportedSigmaRule(f"Quantifier pattern '{pat}' matches no selections")


def evaluate_condition(cond_str, detection, event_dict):
    # Evaluate a Sigma boolean condition against detection selections and a normalized event.
    tokens = _tokenize_condition(str(cond_str))
    sel_names = [k for k in detection if k not in ("condition", "timeframe")]
    cache = {}

    def _eval_sel(name):
        if name not in cache:
            if name not in detection:
                raise UnsupportedSigmaRule(f"Missing selection '{name}'")
            cache[name] = _match_selection(detection[name], event_dict)
        return cache[name]

    pos = [0]

    def _peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def _consume():
        t = tokens[pos[0]]
        pos[0] += 1
        return t

    def _parse_or():
        val = _parse_and()
        while _peek() and _peek()[0] == "OR":
            _consume()
            rhs = _parse_and()
            val = val or rhs
        return val

    def _parse_and():
        val = _parse_not()
        while _peek() and _peek()[0] == "AND":
            _consume()
            rhs = _parse_not()
            val = val and rhs
        return val

    def _parse_not():
        if _peek() and _peek()[0] == "NOT":
            _consume()
            return not _parse_not()
        return _parse_atom()

    def _parse_atom():
        tok = _peek()
        if tok is None:
            raise UnsupportedSigmaRule("Unexpected end of condition")
        kind, val = _consume()
        if kind == "(":
            inner = _parse_or()
            nxt = _peek()
            if not nxt or nxt[0] != ")":
                raise UnsupportedSigmaRule("Unbalanced parentheses in condition")
            _consume()
            return inner
        if kind == "IDENT":
            return _eval_sel(val)
        if kind == "QUANT":
            quant, pat = val
            targets = sel_names if pat == "them" else [
                s for s in sel_names if re.fullmatch(pat.replace("*", ".*"), s)
            ]
            if not targets:
                raise UnsupportedSigmaRule(f"No selections match '{pat}'")
            if quant == "1":
                return any(_eval_sel(t) for t in targets)
            return all(_eval_sel(t) for t in targets)
        raise UnsupportedSigmaRule(f"Unexpected token {val} in condition")

    res = _parse_or()
    if pos[0] != len(tokens):
        raise UnsupportedSigmaRule(f"Unexpected trailing token in condition: {tokens[pos[0]]}")
    return res


def _extract_event_ids_hint(doc):
    # Extract required EventID values if explicitly constrained in the rule detection block.
    det = doc.get("detection") or {}
    sel = det.get("selection")
    if isinstance(sel, dict) and "EventID" in sel:
        v = sel["EventID"]
        if isinstance(v, int):
            return {v}
        if isinstance(v, list) and all(isinstance(x, int) for x in v):
            return set(v)
    return None


def load_sigma_rules(rules_dir=SIGMA_DIR):
    # Load and index supported Windows Sigma rules, tracking unsupported/invalid rules separately.
    base = Path(rules_dir)
    if not base.exists():
        return [], [], {"missing_rules_dir": True}

    # Support either full sigma_rules/ repo layout or a custom folder of *.yml files.
    candidate_dirs = [base / sub for sub in _ACTIVE_RULE_SUBDIRS if (base / sub).is_dir()]
    if not candidate_dirs:
        candidate_dirs = [base]

    rule_files = sorted(
        p for d in candidate_dirs for p in d.rglob("*")
        if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    )

    loaded = []
    unsupported = []
    for rf in rule_files:
        try:
            rel = rf.relative_to(ROOT_DIR).as_posix()
        except ValueError:
            rel = rf.as_posix()
        try:
            doc = yaml.safe_load(rf.read_text(encoding="utf-8", errors="replace"))
            validate_sigma_rule(doc)
        except UnsupportedSigmaRule as exc:
            unsupported.append({"file": rel, "reason": str(exc)})
            continue
        except Exception as exc:
            unsupported.append({"file": rel, "reason": f"YAML error: {exc}"})
            continue

        ls = doc.get("logsource") or {}
        loaded.append(
            {
                "file": rel,
                "id": str(doc.get("id") or rel),
                "title": str(doc.get("title") or rf.stem),
                "level": str(doc.get("level") or "medium").lower(),
                "status": str(doc.get("status") or "experimental").lower(),
                "description": str(doc.get("description") or ""),
                "tags": list(doc.get("tags") or []),
                "references": list(doc.get("references") or []),
                "falsepositives": list(doc.get("falsepositives") or []),
                "category": (ls.get("category") or "").lower(),
                "service": (ls.get("service") or "").lower(),
                "detection": doc["detection"],
                "event_ids_hint": _extract_event_ids_hint(doc),
            }
        )

    stats = {
        "candidate_files": len(rule_files),
        "loaded_rules": len(loaded),
        "unsupported_rules": len(unsupported),
    }
    return loaded, unsupported, stats


def _infer_sigma_logsource(channel, provider, eid):
    # Map Windows EVTX Channel/Provider/EventID to Sigma (category, service) pairs.
    ch = (channel or "").lower()
    prov = (provider or "").lower()
    categories = set()
    services = set()

    if "security" in ch or "security-auditing" in prov:
        services.add("security")
        if eid == 4688:
            categories.add("process_creation")
    elif ch == "system" or "service control manager" in prov or "eventlog" in prov:
        services.add("system")
    elif ch == "application":
        services.add("application")
    elif "powershell" in ch:
        if "operational" in ch:
            if eid == 4104:
                categories.add("ps_script")
            elif eid == 4103:
                categories.add("ps_module")
        else:
            services.add("powershell-classic")
            if eid == 400:
                categories.add("ps_classic_start")
    elif "sysmon" in ch or "sysmon" in prov:
        services.add("sysmon")
        sysmon_map = {
            1: "process_creation",
            3: "network_connection",
            6: "driver_load",
            7: "image_load",
            8: "create_remote_thread",
            10: "process_access",
            11: "file_event",
            12: "registry_event",
            13: "registry_set",
            14: "registry_event",
            17: "pipe_created",
            18: "pipe_created",
            22: "dns_query",
            23: "file_delete",
        }
        if eid in sysmon_map:
            categories.add(sysmon_map[eid])
    elif "windows defender" in ch:
        services.add("windefend")

    return categories, services


def parse_evtx_to_sigma_events(path):
    # Parse all records in an .evtx file into normalized Sigma event dicts.
    events = []
    with Evtx(path) as log:
        for rec in log.records():
            try:
                root = ET.fromstring(rec.xml())
                sys_node = root.find("e:System", NS)
                if sys_node is None:
                    continue
                eid_node = sys_node.find("e:EventID", NS)
                if eid_node is None or eid_node.text is None:
                    continue
                eid = int(eid_node.text.strip())
                time_node = sys_node.find("e:TimeCreated", NS)
                prov_node = sys_node.find("e:Provider", NS)
                chan_node = sys_node.find("e:Channel", NS)
                rec_node = sys_node.find("e:EventRecordID", NS)
                comp_node = sys_node.find("e:Computer", NS)
                sec_node = sys_node.find("e:Security", NS)

                channel = (chan_node.text or "").strip() if chan_node is not None and chan_node.text else ""
                provider = prov_node.get("Name") if prov_node is not None else ""
                ev = {
                    "EventID": eid,
                    "Channel": channel,
                    "Provider_Name": provider,
                    "Computer": comp_node.text.strip() if comp_node is not None and comp_node.text else "",
                    "RecordID": rec_node.text.strip() if rec_node is not None and rec_node.text else "",
                    "TimeCreated": _normalize_utc(time_node.get("SystemTime") if time_node is not None else ""),
                    "SubjectUserSid": sec_node.get("UserID") if sec_node is not None else "",
                }
                ed = root.find("e:EventData", NS)
                if ed is not None:
                    for elem in ed:
                        name = elem.get("Name")
                        if name:
                            ev[name] = elem.text if elem.text is not None else ""

                # Standard Sigma aliases for Security 4688 & Service 7045/4697
                if eid == 4688:
                    if "NewProcessName" in ev and "Image" not in ev:
                        ev["Image"] = ev["NewProcessName"]
                    if "ParentProcessName" in ev and "ParentImage" not in ev:
                        ev["ParentImage"] = ev["ParentProcessName"]
                    if "SubjectUserName" in ev and "User" not in ev:
                        dom = ev.get("SubjectDomainName", "")
                        ev["User"] = f"{dom}\\{ev['SubjectUserName']}" if dom else ev["SubjectUserName"]
                if eid == 7045 and "ImagePath" in ev and "ServiceFileName" not in ev:
                    ev["ServiceFileName"] = ev["ImagePath"]

                cats, svcs = _infer_sigma_logsource(channel, provider, eid)
                ev["_categories"] = cats
                ev["_services"] = svcs
                events.append(ev)
            except Exception:
                continue
    return events


def _index_rules(rules):
    # Index loaded Sigma rules by category and service for fast per-event lookup.
    by_cat = {}
    by_svc = {}
    for r in rules:
        if r["category"]:
            by_cat.setdefault(r["category"], []).append(r)
        elif r["service"]:
            by_svc.setdefault(r["service"], []).append(r)
    return by_cat, by_svc


def evaluate_events(events, rules, artifact_rel, start_id=1):
    # Evaluate normalized events against indexed Sigma rules and return enriched findings.
    by_cat, by_svc = _index_rules(rules)
    findings = []
    seen = set()

    for ev in events:
        eid = ev.get("EventID")
        candidate_rules = []
        for cat in ev.get("_categories", ()):
            candidate_rules.extend(by_cat.get(cat, ()))
        for svc in ev.get("_services", ()):
            candidate_rules.extend(by_svc.get(svc, ()))

        for rule in candidate_rules:
            hint = rule["event_ids_hint"]
            if hint is not None and eid not in hint:
                continue
            try:
                matched = evaluate_condition(rule["detection"]["condition"], rule["detection"], ev)
            except UnsupportedSigmaRule:
                continue
            if not matched:
                continue

            dedup = (rule["id"], artifact_rel, str(ev.get("RecordID") or ""))
            if dedup in seen:
                continue
            seen.add(dedup)

            sev, base_conf = LEVEL_MAP.get(rule["level"], ("Medium", "medium"))
            conf = "high" if (rule["status"] == "stable" and sev in ("Critical", "High")) else base_conf
            mitre = [
                t.split(".", 1)[1].upper()
                for t in rule["tags"]
                if isinstance(t, str) and t.lower().startswith("attack.t")
            ]

            evidence_fields = {
                k: v for k, v in ev.items()
                if not k.startswith("_") and k in ("EventID", "Channel", "Computer", "RecordID", "Image", "CommandLine", "ParentImage", "ServiceName", "ImagePath", "ScriptBlockText", "TargetFilename") and v
            }
            findings.append(
                {
                    "id": f"SIGMA-{start_id + len(findings):04d}",
                    "source": "sigma",
                    "timestamp": ev.get("TimeCreated", ""),
                    "severity": sev,
                    "confidence": conf,
                    "classification": "sigma_detection",
                    "title": f"Sigma: {rule['title']}",
                    "description": rule["description"] or f"Matched Sigma rule {rule['title']} on Event ID {eid}",
                    "artifact_path": artifact_rel,
                    "rule_id": rule["id"],
                    "rule_title": rule["title"],
                    "rule_file": rule["file"],
                    "level": rule["level"],
                    "status": rule["status"],
                    "tags": rule["tags"],
                    "mitre_techniques": mitre,
                    "references": rule["references"],
                    "falsepositives": rule["falsepositives"],
                    "event_id": eid,
                    "record_id": ev.get("RecordID"),
                    "channel": ev.get("Channel"),
                    "computer": ev.get("Computer"),
                    "matched_fields": evidence_fields,
                }
            )
    return findings


def scan_sigma_logs(case_dir, rules_dir=SIGMA_DIR):
    # Evaluate all EVTX files under case_dir/artifacts/ against vetted SigmaHQ rules.
    rules, unsupported, stats = load_sigma_rules(rules_dir)
    artifacts_dir = os.path.join(case_dir, "artifacts")
    findings = []
    events_scanned = 0
    channels_seen = set()

    if rules and os.path.isdir(artifacts_dir):
        for root, dirs, files in os.walk(artifacts_dir):
            dirs.sort()
            for fn in sorted(files):
                if not fn.lower().endswith(".evtx"):
                    continue
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, case_dir).replace("\\", "/")
                try:
                    ev_list = parse_evtx_to_sigma_events(full)
                except Exception as exc:
                    logging.warning("Sigma EVTX skip %s: %s", rel, exc)
                    continue
                events_scanned += len(ev_list)
                for ev in ev_list:
                    if ev.get("Channel"):
                        channels_seen.add(ev["Channel"])
                findings.extend(evaluate_events(ev_list, rules, rel, start_id=len(findings) + 1))

    logging.info(
        "Sigma scan: loaded_rules=%d unsupported_rules=%d events_scanned=%d channels=%d matches=%d",
        stats.get("loaded_rules", 0),
        stats.get("unsupported_rules", 0),
        events_scanned,
        len(channels_seen),
        len(findings),
    )

    findings_dir = os.path.join(case_dir, "findings")
    os.makedirs(findings_dir, exist_ok=True)
    out_path = os.path.join(findings_dir, "sigma.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)
    return findings
