import json

from modules.timeline import build_timeline


def _finding(fid, source, ts, severity="High", title="Event"):
    return {
        "id": fid,
        "source": source,
        "timestamp": ts,
        "severity": severity,
        "title": title,
        "description": "Test detail",
        "artifact_path": "artifacts/sample",
    }


def test_build_timeline_sorts_and_excludes_old_timeline(tmp_path):
    # Verify findings merge in chronological order, undated items go last, and old timeline.json is ignored.
    fdir = tmp_path / "findings"
    fdir.mkdir()
    (fdir / "yara.json").write_text(
        json.dumps([
            _finding("YARA-1", "yara", "", title="Undated YARA"),
            _finding("YARA-2", "yara", "2026-12-09T12:00:00Z", title="Later hit"),
        ]),
        encoding="utf-8",
    )
    (fdir / "events.json").write_text(
        json.dumps([
            _finding("EVTX-1", "evtx", "2026-12-09T09:30:00+00:00", "Critical", "Earlier event"),
        ]),
        encoding="utf-8",
    )
    (fdir / "timeline.json").write_text(
        json.dumps([_finding("OLD-1", "evtx", "2026-01-01T00:00:00Z")]),
        encoding="utf-8",
    )

    result = build_timeline(str(tmp_path))
    assert [item["id"] for item in result] == ["EVTX-1", "YARA-2", "YARA-1"]

    saved = json.loads((fdir / "timeline.json").read_text(encoding="utf-8"))
    assert [item["id"] for item in saved] == ["EVTX-1", "YARA-2", "YARA-1"]


def test_build_timeline_empty_case(tmp_path):
    # Verify build_timeline handles a case directory with no findings yet.
    result = build_timeline(str(tmp_path))
    assert result == []
    assert (tmp_path / "findings" / "timeline.json").exists()