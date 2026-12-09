import json

from modules.findings import (
    load_findings,
    score_severity,
    sort_by_severity,
    summarize_severities,
    validate_finding,
)


def _sample(fid="YARA-0001", source="yara", severity="High", title="Hit"):
    return {
        "id": fid,
        "source": source,
        "timestamp": "2026-12-09T10:00:00Z",
        "severity": severity,
        "title": title,
        "description": "Detail",
        "artifact_path": "artifacts/test.bin",
    }


def test_validate_finding():
    # Verify valid findings pass and missing/invalid fields fail.
    assert validate_finding(_sample())[0] is True
    assert validate_finding({"id": "X"})[0] is False
    assert validate_finding(_sample(source="unknown"))[0] is False
    assert validate_finding(_sample(severity="Extreme"))[0] is False


def test_load_findings_skips_invalid_and_timeline(tmp_path):
    # Verify load_findings merges valid files, skips bad records, and ignores timeline.json.
    fdir = tmp_path / "findings"
    fdir.mkdir()
    (fdir / "yara.json").write_text(
        json.dumps([_sample(severity="high"), {"bad": "record"}]), encoding="utf-8"
    )
    (fdir / "events.json").write_text(
        json.dumps([_sample("EVTX-0001", "evtx", "Critical", "Log cleared")]),
        encoding="utf-8",
    )
    (fdir / "timeline.json").write_text(
        json.dumps([_sample("TL-1", "evtx", "Low", "Should be ignored")]),
        encoding="utf-8",
    )
    (fdir / "broken.json").write_text("{not json", encoding="utf-8")

    items = load_findings(str(tmp_path))
    assert [i["id"] for i in items] == ["EVTX-0001", "YARA-0001"]
    assert items[1]["severity"] == "High"


def test_scoring_and_sorting():
    # Verify overall score, summary counts, and descending severity sort.
    items = [_sample("1", severity="Low"), _sample("2", severity="Critical"), _sample("3", severity="High")]
    assert score_severity(items) == "Critical"
    assert summarize_severities(items) == {"Critical": 1, "High": 1, "Medium": 0, "Low": 1, "overall": "Critical"}
    assert [i["id"] for i in sort_by_severity(items)] == ["2", "3", "1"]