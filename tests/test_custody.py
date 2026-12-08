import json

from modules.custody import log_step


def test_log_step_appends_entries(tmp_path):
    # Verify log_step creates logs/custody.json and appends sequential steps.
    case_dir = str(tmp_path)
    log_step(case_dir, "phase_1_identify", "os_detect", "ok", "Admin ok")
    log_step(case_dir, "phase_2_memory", "winpmem", "skipped", "Not in VM")

    custody_file = tmp_path / "logs" / "custody.json"
    assert custody_file.exists()

    data = json.loads(custody_file.read_text(encoding="utf-8"))
    assert len(data) == 2
    assert data[0]["step"] == "phase_1_identify"
    assert data[1]["status"] == "skipped"
    assert "time" in data[0]