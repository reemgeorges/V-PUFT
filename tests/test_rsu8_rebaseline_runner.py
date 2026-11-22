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


def test_analysis_separates_sensitivity_and_ablation_variants():
    import pandas as pd
    from scripts.analyze_rsu8_rebaseline import partition_analysis_variants

    frame = pd.DataFrame({"variant_id": [
        "baseline", "freshness_12s", "pdr_0.95",
        "ablation_A_report_mass", "ablation_C_no_diversity_gates",
    ]})
    sensitivity, ablation = partition_analysis_variants(frame)

    assert sensitivity.variant_id.tolist() == ["freshness_12s", "pdr_0.95"]
    assert ablation.variant_id.tolist() == ["ablation_A_report_mass", "ablation_C_no_diversity_gates"]


def test_false_positive_audit_excludes_terminal_rows_and_benign_nonrevocations():
    import pandas as pd
    from scripts.analyze_rsu8_rebaseline import state_aware_false_positives

    rows = pd.DataFrame([
        {"ground_truth_malicious": 0, "predicted_revoked": 1, "previous_state": "trusted", "reason": "qualified_revocation", "qualification_recorded": 1, "case_id": "new-fp"},
        {"ground_truth_malicious": 0, "predicted_revoked": 1, "previous_state": "revoked", "reason": "already_revoked_terminal_state", "qualification_recorded": 1, "case_id": "terminal"},
        {"ground_truth_malicious": 0, "predicted_revoked": 0, "previous_state": "trusted", "reason": "insufficient_evidence", "qualification_recorded": 1, "case_id": "tn"},
    ])
    assert state_aware_false_positives(rows).case_id.tolist() == ["new-fp"]


def test_directional_evidence_union_does_not_inflate_duplicate_roots_across_chunks():
    import pandas as pd
    from scripts.analyze_rsu8_rebaseline import accumulate_directional_evidence

    keys = ["variant_id", "density", "seed", "layout", "architecture", "case_id"]
    first = pd.DataFrame([
        {**dict(zip(keys, ["baseline", 20, 710001, "C8", "C100", "case-1"])), "validity": 1, "direction": 1, "observation_root_id": "r1", "source_id": "s1", "geographic_cell": "g1"},
    ])
    second = pd.DataFrame([
        {**dict(zip(keys, ["baseline", 20, 710001, "C8", "C100", "case-1"])), "validity": 1, "direction": 1, "observation_root_id": "r1", "source_id": "s2", "geographic_cell": "g2"},
        {**dict(zip(keys, ["baseline", 20, 710001, "C8", "C100", "case-1"])), "validity": 1, "direction": -1, "observation_root_id": "r2", "source_id": "s3", "geographic_cell": "g3"},
    ])
    state = {}
    accumulate_directional_evidence(state, first)
    accumulate_directional_evidence(state, second)
    support = state[("baseline", 20, 710001, "C8", "C100", "case-1", 1)]
    oppose = state[("baseline", 20, 710001, "C8", "C100", "case-1", -1)]
    assert support["observation_root_id"] == {"r1"}
    assert support["source_id"] == {"s1", "s2"}
    assert support["geographic_cell"] == {"g1", "g2"}
    assert oppose["observation_root_id"] == {"r2"}


def test_detailed_evidence_architecture_labels_map_to_comparison_architectures():
    import pandas as pd
    from scripts.analyze_rsu8_rebaseline import normalize_evidence_architecture

    source = pd.DataFrame({"architecture": ["centralized_vpuft", "distributed_rsu_vpuft_extension"]})
    assert normalize_evidence_architecture(source).architecture.tolist() == ["C100", "Distributed"]
    with pytest.raises(ValueError, match="unrecognized architecture"):
        normalize_evidence_architecture(pd.DataFrame({"architecture": ["unknown"]}))


def test_all_density_summary_keeps_pooled_and_macro_rates_distinct():
    import pandas as pd
    from scripts.analyze_rsu8_rebaseline import aggregate_all_density_metrics

    metrics = pd.DataFrame([
        {"density": 20, "seed": 1, "layout": "C8", "architecture": "C100",
         "TP": 1, "FP": 0, "TN": 8, "FN": 3, "malicious_revocation_recall": 0.25,
         "trust_precision": 1.0, "false_revocation_rate": 0.0, "trust_f1": 2/3, "mcc": 2/3,
         "case_count": 10, "case_window_eligible": 8, "terminal_excluded_windows": 2,
         "messages_total": 100, "p95_e2e_ms": 10, "messages_per_case": 10,
         "pdr": .9, "p95_ledger_consistency_delay_ms": 1, "cpu_time_seconds_raw": 2,
         "peak_memory_kb": 100, "decision_availability_successes": 1,
         "decision_availability_qualified_denominator": 2, "decision_availability_fraction": .5},
        {"density": 40, "seed": 2, "layout": "C8", "architecture": "C100",
         "TP": 2, "FP": 0, "TN": 7, "FN": 0, "malicious_revocation_recall": 1.0,
         "trust_precision": 1.0, "false_revocation_rate": 0.0, "trust_f1": 1.0, "mcc": 1.0,
         "case_count": 10, "case_window_eligible": 9, "terminal_excluded_windows": 1,
         "messages_total": 300, "p95_e2e_ms": 30, "messages_per_case": 30,
         "pdr": 1.0, "p95_ledger_consistency_delay_ms": 3, "cpu_time_seconds_raw": 4,
         "peak_memory_kb": 300, "decision_availability_successes": 2,
         "decision_availability_qualified_denominator": 4, "decision_availability_fraction": .5},
    ])
    opportunities = pd.DataFrame([
        {"density": 20, "seed": 1, "layout": "C8", "architecture": "C100",
         "attack_message_opportunities": 10, "observed_attack_messages": 9,
         "unobserved_attack_messages": 1, "successfully_detected_attack_messages": 5,
         "missed_attack_messages": 5, "protected_attack_messages": 4,
         "opportunity_detection_recall": .5, "protected_opportunity_fraction": .4},
        {"density": 40, "seed": 2, "layout": "C8", "architecture": "C100",
         "attack_message_opportunities": 30, "observed_attack_messages": 30,
         "unobserved_attack_messages": 0, "successfully_detected_attack_messages": 15,
         "missed_attack_messages": 15, "protected_attack_messages": 12,
         "opportunity_detection_recall": .5, "protected_opportunity_fraction": .4},
    ])

    result = aggregate_all_density_metrics(metrics, opportunities).iloc[0]
    assert (result.TP, result.FP, result.TN, result.FN) == (3, 0, 15, 3)
    assert result.pooled_state_recall == .5
    assert result.macro_state_recall == .625
    assert result.attack_opportunities == 40
    assert result.detected_opportunities == 20
    assert result.pooled_opportunity_detection_recall == .5
    assert result.protected_opportunities == 16
    assert result.pooled_protected_fraction == .4
    assert result.mean_seed_p95_e2e_ms == 20
    assert result.messages_per_case_pooled == 20
