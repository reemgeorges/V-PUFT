from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
import json

from scripts.rsu8_rebaseline_harness import (
    build_common_case_universe,
    central_availability_by_case,
    central_availability_draws,
    classify_decision_availability,
    first_qualification_for_case,
    fixed_witness_routing,
    planned_run_counts,
    paired_central_availability,
    record_first_qualification,
    select_witness_pool,
    validate_observation_root_identity,
    validate_pbft_profile,
    validate_sensor_layouts,
    validate_shared_input_pair,
)


def test_preregistered_run_counts_are_bounded():
    assert planned_run_counts() == {
        "primary_architecture_cells": 200,
        "primary_trace_cells": 100,
        "sensitivity_architecture_cells": 112,
        "sensitivity_new_architecture_runs": 96,
        "ablation_architecture_cells": 48,
        "ablation_new_architecture_runs": 32,
        "total_architecture_runs": 328,
    }


def test_v4_profile_is_fixed_at_four_voters_f_one_quorum_three():
    cfg = SimpleNamespace(
        pbft=SimpleNamespace(validators=("rsu-1", "rsu-2", "rsu-3", "rsu-4"), max_byzantine=1),
        simulation=SimpleNamespace(rsu_count=6),
    )
    assert validate_pbft_profile(cfg) == 3
    cfg_bad = SimpleNamespace(
        pbft=SimpleNamespace(validators=("rsu-1", "rsu-2", "rsu-3", "rsu-4", "rsu-7"), max_byzantine=1),
        simulation=SimpleNamespace(rsu_count=8),
    )
    with pytest.raises(ValueError, match="validator|rsu_count"):
        validate_pbft_profile(cfg_bad)


def test_sensing_layout_adds_only_two_prespecified_nonvoters():
    c6 = [{"id": f"rsu-{i}", "x": i, "y": -i} for i in range(1, 7)]
    c8 = c6 + [
        {"id": "rsu-7", "x": -500.0, "y": 150.0},
        {"id": "rsu-8", "x": 500.0, "y": -150.0},
    ]
    assert validate_sensor_layouts(c6, c8) == ("rsu-7", "rsu-8")
    with pytest.raises(ValueError, match="coordinate|layout|RSU"):
        validate_sensor_layouts(c6, c6 + [{"id": "rsu-7", "x": 0, "y": 0}, c8[-1]])


def test_layout_files_are_exact_registered_c6_c8_projection():
    root = Path(__file__).resolve().parents[1]
    c6 = json.loads((root / "configs/rsu8_rebaseline/rsus_c6.json").read_text(encoding="utf-8"))
    c8 = json.loads((root / "configs/rsu8_rebaseline/rsus_c8.json").read_text(encoding="utf-8"))
    source = json.loads((root / "results/rsu8_pilot/placement_preregistered.json").read_text(encoding="utf-8"))
    registered = source["candidate_rsus"]
    assert c6 == registered[:6]
    assert c8 == registered
    assert validate_sensor_layouts(c6, c8) == ("rsu-7", "rsu-8")


def test_dataset_b_reference_has_original_four_validator_policy_and_transport():
    from vpuft.config import load_config

    root = Path(__file__).resolve().parents[1]
    cfg = load_config(root / "results/urban_roundabout_campaign_corrected_final/effective_config.json")
    assert cfg.pbft.validators == ("rsu-1", "rsu-2", "rsu-3", "rsu-4")
    assert cfg.pbft.max_byzantine == 1
    assert cfg.network.packet_delivery_ratio == pytest.approx(0.98)
    assert cfg.policies["position_offset"].required_sources == 2
    assert all(policy.freshness_window_seconds == pytest.approx(15.0) for policy in cfg.policies.values())


def test_witness_pool_contains_only_original_six_and_requires_all_six():
    nodes = [SimpleNamespace(rsu_id=f"rsu-{i}") for i in range(1, 9)]
    assert [n.rsu_id for n in select_witness_pool(nodes)] == [f"rsu-{i}" for i in range(1, 7)]
    with pytest.raises(ValueError, match="six|RSU"):
        select_witness_pool(nodes[:5])


def test_c6_c8_pair_requires_identical_mobility_messages_and_truth(tmp_path):
    c6, c8 = tmp_path / "C6", tmp_path / "C8"
    c6.mkdir()
    c8.mkdir()
    for name, value in {
        "mobility_trace.csv": "seed,vehicle,time\n1,v1,1.0\n",
        "generated_messages.csv": "seed,message_id,truth\n1,m1,1\n",
        "attack_ground_truth.csv": "seed,vehicle,type,start,end\n1,v1,position_offset,1,5\n",
    }.items():
        (c6 / name).write_text(value, encoding="utf-8")
        (c8 / name).write_text(value, encoding="utf-8")
    assert validate_shared_input_pair(c6, c8)["matched"] is True
    (c8 / "generated_messages.csv").write_text("seed,message_id,truth\n1,m2,1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="generated_messages"):
        validate_shared_input_pair(c6, c8)


def test_c6_c8_pair_hashes_losslessly_compressed_inputs_by_original_content(tmp_path):
    import gzip

    c6, c8 = tmp_path / "C6", tmp_path / "C8"
    c6.mkdir()
    c8.mkdir()
    for name, value in {
        "mobility_trace.csv": b"seed,vehicle,time\n710001,v1,1.0\n",
        "generated_messages.csv": b"seed,message_id,truth\n710001,m1,1\n",
        "attack_ground_truth.csv": b"seed,vehicle,type,start,end\n710001,v1,position_offset,1,5\n",
    }.items():
        (c6 / name).write_bytes(value)
        with gzip.open(c8 / f"{name}.gz", "wb") as handle:
            handle.write(value)
    assert validate_shared_input_pair(c6, c8)["matched"] is True


def test_one_cam_observed_by_many_rsus_keeps_one_root():
    rows = [
        {"message_id": "cam-1-v1-000001", "source_kind": "rsu", "observation_root_id": "root-a"},
        {"message_id": "cam-1-v1-000001", "source_kind": "rsu", "observation_root_id": "root-a"},
    ]
    assert validate_observation_root_identity(rows) == {"cam-1-v1-000001": "root-a"}
    rows[1]["observation_root_id"] = "root-b"
    with pytest.raises(ValueError, match="root|inflation"):
        validate_observation_root_identity(rows)


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"ground_truth_malicious": False}, "not_in_denominator"),
        ({"ground_truth_malicious": True, "terminal_before_start": True}, "already_terminal"),
        ({"ground_truth_malicious": True, "qe_qualified": False}, "insufficient_evidence"),
        ({"ground_truth_malicious": True, "qe_qualified": True, "architecture": "C100", "reason": "central_server_unavailable", "central_available": False}, "central_server_unavailability"),
        ({"ground_truth_malicious": True, "qe_qualified": True, "architecture": "Distributed", "committed": True, "new_state": "revoked"}, "successful_committed_revocation"),
        ({"ground_truth_malicious": True, "qe_qualified": True, "architecture": "Distributed", "reason": "consensus_timeout"}, "consensus_or_requalification_failure"),
    ],
)
def test_decision_availability_classification_is_explicit(kwargs, expected):
    defaults = {
        "ground_truth_malicious": True,
        "terminal_before_start": False,
        "qe_qualified": None,
        "architecture": "Distributed",
        "reason": "",
        "committed": False,
        "new_state": "quarantined",
    }
    defaults.update(kwargs)
    assert classify_decision_availability(**defaults) == expected


def test_qualification_recorder_preserves_result_and_restores_method():
    result = SimpleNamespace(qualified=True, reason="evidence_qualified", decision_margin=0.61)

    class Engine:
        def qualify(self, case, now):
            return result

    engine = Engine()
    original = engine.qualify
    seen = {}
    restore = record_first_qualification(engine, seen)
    assert engine.qualify(SimpleNamespace(case_id="case-1"), 4.0) is result
    assert seen["case-1"][0]["time"] == 4.0
    assert seen["case-1"][0]["qualified"] is True
    restore()
    assert engine.qualify.__func__ is original.__func__


def test_actual_distributed_architecture_constructs_only_six_ledger_replicas():
    from vpuft.architectures.distributed_extension import DistributedRSUExtendedVPUFT
    from vpuft.config import load_config
    from vpuft.crypto import KeyRegistry

    root = Path(__file__).resolve().parents[1]
    config = load_config(root / "results/urban_roundabout_campaign_corrected_final/effective_config.json")
    config = replace(config, simulation=replace(config.simulation, rsu_count=6))
    assert validate_pbft_profile(config) == 3
    result = DistributedRSUExtendedVPUFT(
        config, KeyRegistry(config.security.deterministic_master_seed)
    ).run([], seed=710001)
    assert result.extension_metrics["writable_validator_replicas"] == 4
    assert result.extension_metrics["readable_rsu_replicas"] == 6
    assert "rsu-7" not in result.extension_metrics["coordinator_counts"]
    assert "rsu-8" not in result.extension_metrics["coordinator_counts"]


def test_witness_route_patch_is_scoped_and_selects_only_original_six():
    from vpuft.sumo import runner

    nodes = [
        SimpleNamespace(rsu_id=f"rsu-{i}", x=1000.0 + i, y=1000.0 + i)
        for i in range(1, 7)
    ] + [
        SimpleNamespace(rsu_id="rsu-7", x=0.0, y=0.0),
        SimpleNamespace(rsu_id="rsu-8", x=1.0, y=1.0),
    ]
    original = runner.nearest_rsu
    with fixed_witness_routing():
        selected = runner.nearest_rsu(0.0, 0.0, nodes)
        assert selected.rsu_id in {f"rsu-{i}" for i in range(1, 7)}
    assert runner.nearest_rsu is original


def test_c100_reason_alone_does_not_prove_server_outage():
    outcome = classify_decision_availability(
        ground_truth_malicious=True,
        qe_qualified=True,
        architecture="C100",
        reason="central_server_unavailable",
        central_available=None,
    )
    assert outcome == "availability_unknown"


def test_c100_outage_classification_requires_reconstructed_unavailable_assignment():
    outcome = classify_decision_availability(
        ground_truth_malicious=True,
        qe_qualified=True,
        architecture="C100",
        reason="central_server_unavailable",
        central_available=True,
    )
    assert outcome == "other_modeled_completion_failure"


def test_c100_availability_schedule_matches_seeded_case_order():
    cases = [
        SimpleNamespace(case_id="late", opened_at=2.0),
        SimpleNamespace(case_id="early-b", opened_at=1.0),
        SimpleNamespace(case_id="early-a", opened_at=1.0),
    ]
    first = central_availability_by_case(cases, seed=710001, availability=0.995)
    reordered = central_availability_by_case(list(reversed(cases)), seed=710001, availability=0.995)
    assert first == reordered
    assert set(first) == {"late", "early-a", "early-b"}


def test_paired_central_availability_uses_one_union_draw_map_for_layout_subsets():
    opened = {"case-b": 2.0, "case-a": 1.0, "case-c": 3.0}
    draws = central_availability_draws(opened, seed=710001)
    reversed_union = central_availability_draws(dict(reversed(list(opened.items()))), seed=710001)
    c6_ids = {"case-a", "case-b"}
    c8_ids = {"case-a", "case-c"}
    c6_draws = {case_id: draws[case_id] for case_id in c6_ids}
    c8_draws = {case_id: draws[case_id] for case_id in c8_ids}
    assert draws == reversed_union
    assert c6_draws["case-a"] == c8_draws["case-a"]
    assert set(c6_draws) == c6_ids and set(c8_draws) == c8_ids


def test_paired_availability_context_supplies_layout_invariant_draws_and_restores():
    import vpuft.architectures.centralized as centralized

    opened = {"late": 2.0, "early": 1.0}
    draws = central_availability_draws(opened, seed=710002)
    cases = [SimpleNamespace(case_id="late", opened_at=2.0), SimpleNamespace(case_id="early", opened_at=1.0)]
    original = centralized.random
    with paired_central_availability(draws, cases, expected_seed=710913):
        rng = centralized.random.Random(710913)
        assert [rng.random(), rng.random()] == [draws["early"], draws["late"]]
    assert centralized.random is original


def test_paired_availability_context_rejects_incomplete_draw_consumption():
    cases = [SimpleNamespace(case_id="case-1", opened_at=1.0)]
    draws = central_availability_draws({"case-1": 1.0, "case-2": 2.0}, seed=710001)
    with pytest.raises(RuntimeError, match="consumed fewer availability draws"):
        with paired_central_availability(draws, cases, expected_seed=710912):
            import vpuft.architectures.centralized as centralized
            centralized.random.Random(710912)


def test_first_qualification_uses_earliest_recorded_engine_call():
    attempts = {
        "case-1": [
            {"time": 7.5, "qualified": True},
            {"time": 3.0, "qualified": False},
        ]
    }
    assert first_qualification_for_case(attempts, "case-1")["time"] == 3.0
    assert first_qualification_for_case(attempts, "missing") is None


def test_common_case_universe_retains_zero_observation_attack_windows():
    attacks = [{
        "message_id": "cam-710001-veh_001-000000",
        "seed": 710001,
        "sender_vehicle_id": "veh_001",
        "generated_at": 14.999,
        "ground_truth_malicious": True,
    }]
    universe = build_common_case_universe(
        observed_case_ids=["case-urban_roundabout-710001-veh_002-w0000"],
        attack_rows=attacks,
        emission_times={"cam-710001-veh_001-000000": 14.999},
        seed=710001,
    )
    assert universe == {
        "case-urban_roundabout-710001-veh_001-w0000": True,
        "case-urban_roundabout-710001-veh_002-w0000": False,
    }


def test_common_case_universe_uses_exact_15_second_boundary():
    attacks = [{
        "message_id": "cam-710001-veh_001-000001",
        "seed": 710001,
        "sender_vehicle_id": "veh_001",
        "generated_at": 15.0,
        "ground_truth_malicious": True,
    }]
    universe = build_common_case_universe(
        observed_case_ids=[],
        attack_rows=attacks,
        emission_times={"cam-710001-veh_001-000001": 15.0},
        seed=710001,
    )
    assert list(universe) == ["case-urban_roundabout-710001-veh_001-w0001"]


def test_common_case_universe_replay_uses_registered_replay_emission_mapping():
    attacks = [{
        "message_id": "replay-cam-710001-veh_001-000000",
        "sender_vehicle_id": "veh_001", "seed": 710001,
        "ground_truth_malicious": True,
    }]
    universe = build_common_case_universe(
        observed_case_ids=[], attack_rows=attacks,
        emission_times={"cam-710001-veh_001-000000": 29.0}, seed=710001,
    )
    assert list(universe) == ["case-urban_roundabout-710001-veh_001-w0001"]
