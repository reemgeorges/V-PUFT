from dataclasses import replace
import gzip
import hashlib
from pathlib import Path

import pytest

from scripts.rsu8_rebaseline_harness import build_stage_cells, build_sensitivity_configs


@pytest.mark.parametrize(
    ("stage", "expected"),
    [
        ("pilot", 16),
        ("primary_remaining", 184),
        ("sensitivity_pilot", 48),
        ("sensitivity_remaining", 48),
        ("ablation_pilot", 16),
        ("ablation_remaining", 16),
    ],
)
def test_stage_cell_counts_are_bounded_and_nonduplicating(stage, expected):
    cells = build_stage_cells(stage)
    assert len(cells) == expected
    assert len({tuple(cell.values()) for cell in cells}) == expected


def test_sensitivity_configs_change_only_preregistered_factor():
    from vpuft.config import load_config

    root = Path(__file__).resolve().parents[1]
    base = load_config(root / "results/urban_roundabout_campaign_corrected_final/effective_config.json")
    variants = build_sensitivity_configs(base)
    assert set(variants) == {
        "freshness_12s", "freshness_30s", "position_sources_1",
        "position_sources_3", "pdr_0.95", "pdr_1.00",
    }
    assert variants["freshness_12s"].network == base.network
    assert variants["freshness_30s"].policies["position_offset"].required_sources == 2
    assert variants["position_sources_1"].network == base.network
    assert variants["position_sources_3"].policies["position_offset"].freshness_window_seconds == 15.0
    assert variants["pdr_0.95"].policies == base.policies
    assert variants["pdr_1.00"].network.packet_delivery_ratio == 1.0


def test_verified_gzip_archive_preserves_exact_source_bytes(tmp_path):
    from scripts.run_rsu8_rebaseline import gzip_verify_file

    source = tmp_path / "trace.csv"
    source.write_bytes((b"seed,case,message\n710001,c1,m1\n" * 100))
    original = hashlib.sha256(source.read_bytes()).hexdigest()
    record = gzip_verify_file(source, remove_source=False)
    archived = Path(record["archive_path"])
    assert archived.exists()
    assert hashlib.sha256(gzip.decompress(archived.read_bytes())).hexdigest() == original
    assert record["source_sha256"] == original
    assert source.exists()


def test_verified_gzip_rejects_existing_archive_without_overwrite(tmp_path):
    from scripts.run_rsu8_rebaseline import gzip_verify_file

    source = tmp_path / "trace.jsonl"
    source.write_text("{}\n", encoding="utf-8")
    archive = Path(str(source) + ".gz")
    archive.write_bytes(b"do-not-overwrite")
    with pytest.raises(FileExistsError):
        gzip_verify_file(source)
    assert archive.read_bytes() == b"do-not-overwrite"


def test_frozen_dataset_a_and_b_hashes_match_preservation_manifest():
    from scripts.run_rsu8_rebaseline import verify_frozen_hashes

    hashes = verify_frozen_hashes()
    assert hashes["results/urban_roundabout_campaign_corrected_final/combined/density_decisions.csv"]
    assert hashes["results/urban_roundabout_campaign/combined/density_decisions.csv"]


def test_independent_method_b_recomputation_keeps_first_revocation_and_excludes_later_windows():
    from scripts.validate_rsu8_rebaseline import recompute_method_b

    rows = [
        {"case_id": "case-urban_roundabout-710001-veh_1-w0000", "vehicle_id": "veh_1",
         "seed": 710001, "architecture": "C100", "density": 20,
         "ground_truth_malicious": 1, "committed": 0, "new_state": "trusted"},
        {"case_id": "case-urban_roundabout-710001-veh_1-w0001", "vehicle_id": "veh_1",
         "seed": 710001, "architecture": "C100", "density": 20,
         "ground_truth_malicious": 1, "committed": 1, "new_state": "revoked"},
        {"case_id": "case-urban_roundabout-710001-veh_1-w0002", "vehicle_id": "veh_1",
         "seed": 710001, "architecture": "C100", "density": 20,
         "ground_truth_malicious": 1, "committed": 0, "new_state": "revoked"},
        {"case_id": "case-urban_roundabout-710001-veh_1-w0003", "vehicle_id": "veh_1",
         "seed": 710001, "architecture": "C100", "density": 20,
         "ground_truth_malicious": 0, "committed": 0, "new_state": "revoked"},
    ]
    result = recompute_method_b(rows)
    assert (result["TP"], result["FP"], result["TN"], result["FN"]) == (1, 0, 0, 1)
    assert result["eligible_windows"] == 2
    assert result["terminal_excluded_windows"] == 2


def test_resume_context_allows_only_postpilot_analysis_files_and_same_execution_sources():
    from scripts.resume_rsu8_rebaseline import compatible_resume_context

    saved = {
        "design": "study-v1", "base_branch": "research/rsu8-dual-architecture-2026-11-20",
        "accepted_release_commit": "base", "frozen_dataset_b_commit": "dataset-b",
        "preregistration_sha256": "plan", "effective_baseline_config_sha256": "config",
        "layout_sha256": {"C6": "six", "C8": "eight"}, "raw_storage_root": "local-root",
        "density": [20, 100], "seeds": [710001, 710002],
        "architecture": ["C100", "Distributed"], "layouts": ["C6", "C8"],
        "expected_architecture_runs": 328, "caps": {"wall_seconds": 21600},
        "execution_commit": "commit-a",
        "source_sha256": {"scripts/run_rsu8_rebaseline.py": "run-hash",
                           "tests/test_rsu8_rebaseline_runner.py": "old-test-hash"},
    }
    current = {**saved, "execution_commit": "commit-b",
               "source_sha256": {"scripts/run_rsu8_rebaseline.py": "run-hash",
                                 "tests/test_rsu8_rebaseline_runner.py": "new-test-hash"}}
    changed = {"scripts/validate_rsu8_rebaseline.py", "tests/test_rsu8_rebaseline_runner.py",
               "scripts/resume_rsu8_rebaseline.py", "scripts/analyze_rsu8_rebaseline.py", "results/rsu8_rebaseline/.gitignore"}
    ok, _ = compatible_resume_context(saved, current, changed)
    assert ok

    changed_runtime = {**current, "source_sha256": {**current["source_sha256"],
                                                     "scripts/run_rsu8_rebaseline.py": "changed"}}
    ok, reason = compatible_resume_context(saved, changed_runtime, changed)
    assert not ok
    assert "execution/provenance source changed" in reason


def test_resume_context_rejects_unapproved_postpilot_file_changes():
    from scripts.resume_rsu8_rebaseline import compatible_resume_context

    saved = {
        "design": "x", "base_branch": "research/rsu8-dual-architecture-2026-11-20",
        "execution_commit": "a", "source_sha256": {"scripts/runner.py": "same"},
    }
    current = dict(saved, execution_commit="b")
    ok, reason = compatible_resume_context(saved, current, {"src/vpuft/qualification.py"})
    assert not ok
    assert "unexpected files" in reason


def test_primary_stage_validator_requires_pilot_plus_all_184_remaining_cells():
    from scripts.validate_rsu8_rebaseline import expected_validation_counts

    assert expected_validation_counts("pilot") == (16, 4)
    assert expected_validation_counts("primary_remaining") == (200, 50)
    assert expected_validation_counts("sensitivity_pilot") == (248, 50)
    assert expected_validation_counts("sensitivity_remaining") == (296, 50)
    assert expected_validation_counts("ablation_pilot") == (312, 50)
    assert expected_validation_counts("ablation_remaining") == (328, 50)


def test_primary_stage_validator_rejects_unknown_stage():
    from scripts.validate_rsu8_rebaseline import expected_validation_counts

    with pytest.raises(ValueError, match="unsupported validation stage"):
        expected_validation_counts("unknown_stage")

def test_variant_pair_merge_uses_variant_plus_complete_case_key_without_dropping_rows():
    import pandas as pd
    from scripts.analyze_rsu8_rebaseline import pair_variant_rows

    keys = ["density", "seed", "layout", "architecture"]
    variants = pd.DataFrame([
        {"variant_id": "freshness_12s", "density": 20, "seed": 710001, "layout": "C8", "architecture": "C100", "recall": 0.4},
        {"variant_id": "pdr_0.95", "density": 20, "seed": 710001, "layout": "C8", "architecture": "C100", "recall": 0.5},
    ])
    baseline = pd.DataFrame([
        {"density": 20, "seed": 710001, "layout": "C8", "architecture": "C100", "recall": 0.3},
    ])
    paired = pair_variant_rows(variants, baseline, keys=keys)

    assert len(paired) == 2
    assert paired["variant_id"].tolist() == ["freshness_12s", "pdr_0.95"]
    assert paired["recall_delta"].tolist() == pytest.approx([0.1, 0.2])


def test_variant_pair_merge_rejects_duplicate_complete_comparison_keys():
    import pandas as pd
    from scripts.analyze_rsu8_rebaseline import pair_variant_rows

    keys = ["density", "seed", "layout", "architecture"]
    variants = pd.DataFrame([
        {"variant_id": "freshness_12s", "density": 20, "seed": 710001, "layout": "C8", "architecture": "C100", "recall": 0.4},
        {"variant_id": "freshness_12s", "density": 20, "seed": 710001, "layout": "C8", "architecture": "C100", "recall": 0.5},
    ])
    baseline = pd.DataFrame([
        {"density": 20, "seed": 710001, "layout": "C8", "architecture": "C100", "recall": 0.3},
    ])

    with pytest.raises(ValueError, match="duplicate variant comparison key"):
        pair_variant_rows(variants, baseline, keys=keys)