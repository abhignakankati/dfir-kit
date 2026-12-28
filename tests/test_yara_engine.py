import json
import os
import time
from pathlib import Path

from modules import yara_scan
from validate_yara_rules import validate_rules


def test_yara_engine_externals_collision_dot_rule_and_enrichment(tmp_path, monkeypatch):
    # Verify .rule discovery, namespace collision prevention, real externals, enrichment, and cache invalidation.
    monkeypatch.setattr(yara_scan, "CACHE_ROOT", tmp_path / ".yara_cache")
    yara_scan._IN_MEMORY_CACHE.clear()

    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    # Two files defining the same rule name must not collide when compiled together.
    (rules_dir / "a.yar").write_text(
        'rule SameName { meta: author = "t1" severity = 95 strings: $a = "ALPHA_MARKER" condition: $a }',
        encoding="utf-8",
    )
    (rules_dir / "b.rule").write_text(
        'rule SameName { meta: author = "t2" score = 55 strings: $b = "ALPHA_MARKER" condition: $b }',
        encoding="utf-8",
    )
    # External variable rule (LOKI style) requiring real filename/filetype.
    (rules_dir / "ext.yar").write_text(
        'rule ExtMatch { meta: severity = "medium" strings: $s = "MZ_PAYLOAD" condition: filename == "evil.exe" and filetype == "EXE" and $s }',
        encoding="utf-8",
    )

    target = tmp_path / "case" / "artifacts"
    target.mkdir(parents=True)
    (target / "clean.txt").write_text("completely harmless document", encoding="utf-8")
    (target / "hit.bin").write_text("contains ALPHA_MARKER inside", encoding="utf-8")
    (target / "evil.exe").write_bytes(b"MZ" + b"\x00" * 16 + b"MZ_PAYLOAD")

    out_json = tmp_path / "case" / "findings" / "yara.json"
    findings = yara_scan.scan_folder(str(rules_dir), str(target), str(out_json), case_dir=str(tmp_path / "case"))

    titles = sorted(f["title"] for f in findings)
    assert titles == ["YARA rule matched: ExtMatch", "YARA rule matched: SameName", "YARA rule matched: SameName"]
    assert all(f["artifact_path"] != "artifacts/clean.txt" for f in findings)

    # Verify enriched fields and differentiated severity/confidence.
    sevs = sorted((f["rule_name"], f["severity"], f["confidence"]) for f in findings)
    assert ("ExtMatch", "Medium", "medium") in sevs
    assert ("SameName", "Critical", "high") in sevs
    assert ("SameName", "Medium", "medium") in sevs
    hit = [f for f in findings if f["rule_name"] == "ExtMatch"][0]
    assert len(hit["sha256"]) == 64
    assert hit["file_type"] == "EXE"
    assert hit["matched_strings"] and hit["matched_strings"][0]["identifier"] == "$s"

    # Verify disk cache was created and cache key changes when a rule is modified.
    cache_dirs = list((tmp_path / ".yara_cache").iterdir())
    assert len(cache_dirs) == 1
    first_key = cache_dirs[0].name

    # Second scan reuses cache; modifying a rule invalidates cache key.
    findings_cached = yara_scan.scan_folder(str(rules_dir), str(target), str(out_json), case_dir=str(tmp_path / "case"))
    assert len(findings_cached) == 3

    (rules_dir / "a.yar").write_text(
        'rule SameName { meta: severity = 95 strings: $a = "ALPHA_MARKER" $x = "EXTRA" condition: $a }',
        encoding="utf-8",
    )
    yara_scan.scan_folder(str(rules_dir), str(target), str(out_json), case_dir=str(tmp_path / "case"))
    cache_keys = {p.name for p in (tmp_path / ".yara_cache").iterdir()}
    assert len(cache_keys) == 2 and first_key in cache_keys


def test_yara_engine_skips_oversized_and_quarantined_without_aborting(tmp_path, monkeypatch, caplog):
    # Verify oversized file budget logging and broken rule isolation without aborting valid scans.
    monkeypatch.setattr(yara_scan, "CACHE_ROOT", tmp_path / ".yara_cache")
    yara_scan._IN_MEMORY_CACHE.clear()

    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "good.yar").write_text('rule GoodHit { strings: $a = "BAD" condition: $a }', encoding="utf-8")
    (rules_dir / "broken.yar").write_text('rule Broken { condition: undefined_ident }', encoding="utf-8")

    target = tmp_path / "artifacts"
    target.mkdir()
    (target / "big.bin").write_bytes(b"A" * 200)
    (target / "small.txt").write_text("BAD", encoding="utf-8")

    out_json = tmp_path / "yara.json"
    findings = yara_scan.scan_folder(str(rules_dir), str(target), str(out_json), max_file_size=50, use_cache=False)
    assert len(findings) == 1
    assert findings[0]["artifact_path"] == "artifacts/small.txt"
    assert "exceeds limit" in caplog.text


def test_validate_rules_classifies_and_quarantines(tmp_path):
    # Verify validate_rules accounts for valid, external-recovered, index-skipped, and quarantined files.
    root = tmp_path
    rdir = root / "yara_rules"
    (rdir / "community").mkdir(parents=True)
    (rdir / "signature_base").mkdir(parents=True)
    (rdir / "inquest" / "labs.inquest.net").mkdir(parents=True)

    (rdir / "community" / "index.yar").write_text('include "./ok.yar"', encoding="utf-8")
    (rdir / "community" / "ok.yar").write_text("rule Ok { condition: false }", encoding="utf-8")
    (rdir / "signature_base" / "ext.yar").write_text('rule Ext { condition: filename == "a.exe" }', encoding="utf-8")
    (rdir / "inquest" / "labs.inquest.net" / "dfi.rule").write_text("rule Dfi { condition: new_file }", encoding="utf-8")
    (rdir / "inquest" / "bad.rule").write_text('rule Bad { strings: $a = "unterminated condition: $a }', encoding="utf-8")

    rep_dir = root / "rule_validation"
    rep = validate_rules(rules_dir=rdir, report_dir=rep_dir, root_dir=root)
    assert rep["total_files"] == 5
    assert rep["valid_files"] == 1
    assert rep["recovered_with_externals_files"] == 1
    assert rep["index_skipped_files"] == 1
    assert rep["quarantined_files"] == 2
    assert (rep_dir / "quarantined_rules.json").exists()


def test_production_yara_rules_compile_cache_and_scan_clean_and_benign_files(tmp_path):
    # Benchmark/verify full vetted yara_rules/ compilation, cache load, and zero FPs on benign files.
    rules_dir = Path(__file__).resolve().parent.parent / "yara_rules"
    if not (rules_dir / "elastic").is_dir():
        return

    target = tmp_path / "artifacts"
    target.mkdir()
    (target / "benign_notes.txt").write_text("Hello world! Routine weekly status report for small business.", encoding="utf-8")

    t0 = time.perf_counter()
    out1 = tmp_path / "yara1.json"
    res1 = yara_scan.scan_folder(str(rules_dir), str(target), str(out1))
    d1 = time.perf_counter() - t0

    t1 = time.perf_counter()
    out2 = tmp_path / "yara2.json"
    res2 = yara_scan.scan_folder(str(rules_dir), str(target), str(out2))
    d2 = time.perf_counter() - t1

    assert res1 == []
    assert res2 == []
    assert d2 <= d1 + 0.5


def test_production_bulk_yara_detects_across_all_repositories(tmp_path):
    # Verify bulk-compiled production yara_rules/ triggers community, signature_base (externals), and inquest rules.
    rules_dir = Path(__file__).resolve().parent.parent / "yara_rules"
    if not (rules_dir / "elastic").is_dir():
        return

    target = tmp_path / "artifacts"
    target.mkdir()
    (target / "query.iqy").write_text("WEB\n1\nhttp://example.com/feed\n", encoding="utf-8")
    (target / "cloaked.txt").write_bytes(b"MZ\x90\x00" + b"\x00" * 32)
    (target / "cap_test.txt").write_text(
        "OpenProcess VirtualAllocEx WriteProcessMemory CreateRemoteThread", encoding="utf-8"
    )
    (target / "clean_notes.txt").write_text("Routine administrative notes with no indicators.", encoding="utf-8")

    out_json = tmp_path / "bulk_hits.json"
    findings = yara_scan.scan_folder(str(rules_dir), str(target), str(out_json))
    matched_rules = {f["rule_name"] for f in findings}
    assert "IQY_File" in matched_rules
    assert "EXE_cloaked_as_TXT" in matched_rules
    assert "inject_thread" in matched_rules
    assert all(f["artifact_path"] != "artifacts/clean_notes.txt" for f in findings)
