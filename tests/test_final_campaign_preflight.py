import json
import hashlib

from scripts.record_final_campaign_preflight import next_baseline_pilot


def test_preflight_resumes_first_missing_pilot_without_repeating_passed_cells(tmp_path):
    plan = (("A1", 20, 710001), ("A0", 20, 710001),
            ("A1", 100, 710001), ("A0", 100, 710001))
    for architecture, density, seed in plan[:3]:
        path = tmp_path / f"baseline_{architecture}_d{density}_s{seed}"
        path.mkdir()
        (path / "REFERENCE_COMPARISON.json").write_text(json.dumps({"status": "PASS"}), encoding="utf-8")
        (path / "metrics.json").write_text("{}", encoding="utf-8")
        (path / "OUTPUT_SHA256.json").write_text(json.dumps({
            "metrics.json": hashlib.sha256(b"{}").hexdigest()}), encoding="utf-8")
    assert next_baseline_pilot(tmp_path) == plan[3]


def test_preflight_does_not_skip_an_unverified_pilot(tmp_path):
    path = tmp_path / "baseline_A1_d20_s710001"
    path.mkdir()
    (path / "REFERENCE_COMPARISON.json").write_text(json.dumps({"status": "FAIL"}), encoding="utf-8")
    assert next_baseline_pilot(tmp_path) == ("A1", 20, 710001)
