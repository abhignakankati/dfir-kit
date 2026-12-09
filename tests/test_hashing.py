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

from modules.hashing import main as hash_cli, sha256_file


def test_sha256_empty_and_chunked_file(tmp_path):
    # Verify sha256_file matches empty SHA-256 and handles files larger than chunk size.
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    assert sha256_file(str(empty)) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    big = tmp_path / "big.bin"
    big.write_bytes(b"A" * 1024)
    assert len(sha256_file(str(big), chunk=128)) == 64


def test_hashing_cli_exit_codes(tmp_path):
    # Verify CLI returns 2 on bad args, 1 on missing/tampered manifest, and 0 when intact.
    assert hash_cli([]) == 2
    assert hash_cli([str(tmp_path)]) == 1

    f = tmp_path / "item.txt"
    f.write_text("clean", encoding="utf-8")
    write_manifest(str(tmp_path))
    assert hash_cli([str(tmp_path)]) == 0

    f.write_text("dirty", encoding="utf-8")
    assert hash_cli([str(tmp_path)]) == 1