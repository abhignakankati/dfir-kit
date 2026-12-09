from package_usb import assemble_usb


def test_assemble_usb_creates_required_layout(tmp_path):
    # Verify assemble_usb copies RUN_ME.bat, README.txt, collect.exe, and asset folders.
    repo = tmp_path / "repo"
    (repo / "dist").mkdir(parents=True)
    (repo / "templates").mkdir()
    (repo / "yara_rules").mkdir()
    (repo / "tools").mkdir()

    (repo / "RUN_ME.bat").write_text("@echo off\n", encoding="utf-8")
    (repo / "README.txt").write_text("Operator guide\n", encoding="utf-8")
    (repo / "dist" / "collect.exe").write_bytes(b"MZ")
    (repo / "templates" / "report.html.j2").write_text("<html></html>", encoding="utf-8")

    usb = tmp_path / "DFIR_USB"
    missing = assemble_usb(str(repo), str(usb))
    assert missing == []
    assert (usb / "collect.exe").exists()
    assert (usb / "templates" / "report.html.j2").exists()