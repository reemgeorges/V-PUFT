from scripts.analyze_rsu8_v5_phase3 import compare_cases
from scripts.benchmark_rsu8_v5_primary_cell import save_benchmark_tables


def test_case_comparison_reports_identity_classification_and_state_separately():
    primary = {"a": {"ground_truth_malicious": "0", "predicted_revoked": "0",
                     "committed": "0", "new_state": "trusted", "reason": "benign"}}
    same_class_other_reason = {"a": {**primary["a"], "reason": "other"}}
    report = compare_cases(primary, same_class_other_reason)
    assert report["missing_case_ids"] == []
    assert report["classification_differences"] == []
    assert report["state_or_reason_differences"] == ["a"]
    changed = {"b": {**primary["a"], "predicted_revoked": "1"}}
    report = compare_cases(primary, changed)
    assert report["missing_case_ids"] == ["a"]
    assert report["extra_case_ids"] == ["b"]


def test_bounded_benchmark_saves_measureable_tables(tmp_path):
    output = tmp_path / "pilot.json"
    count = save_benchmark_tables(output, {"METRICS_BY_SEED": [{"TP": 1}],
                                           "RUN_MANIFEST": [{"status": "completed"}]})
    assert count == sum(path.stat().st_size for path in (tmp_path / "pilot").glob("*.csv"))
    assert count > 0
