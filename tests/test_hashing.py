from modules.hashing import write_manifest, verify_manifest


def test_manifest_intact(tmp_path):
    # Verify write_manifest hashes files and verify_manifest returns [] when unchanged.
    sub = tmp_path / "logs"
    sub.mkdir()
    (sub / "collection.log").write_text("started\n", encoding="utf-8")
    (tmp_path / "note.txt").write_text("evidence\n", encoding="utf-8")

    count = write_manifest(str(tmp_path))
    assert count == 2
    assert (tmp_path / "manifest.sha256").exists()
    assert verify_manifest(str(tmp_path)) == []


def test_manifest_detects_tampering(tmp_path):
    # Verify verify_manifest catches a modified file.
    target = tmp_path / "evidence.txt"
    target.write_text("original", encoding="utf-8")
    write_manifest(str(tmp_path))

    target.write_text("tampered", encoding="utf-8")
    assert verify_manifest(str(tmp_path)) == ["evidence.txt"]


def test_manifest_detects_missing_file(tmp_path):
    # Verify verify_manifest catches a deleted file.
    target = tmp_path / "gone.txt"
    target.write_text("data", encoding="utf-8")
    write_manifest(str(tmp_path))

    target.unlink()
    assert verify_manifest(str(tmp_path)) == ["gone.txt"]