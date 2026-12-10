import json
from pathlib import Path

from vpuft.config import load_config


LAYOUT = Path("configs/final_rsu8/rsus_c8.json")


def test_final_c8_layout_matches_approved_fixed_infrastructure():
    rows = json.loads(LAYOUT.read_text(encoding="utf-8"))
    assert [(r["id"], r["x"], r["y"], r["reliability"], r["domain"]) for r in rows] == [
        ("rsu-1", 0, 145, 0.960, "domain-1"),
        ("rsu-2", 145, 0, 0.948, "domain-1"),
        ("rsu-3", 0, -145, 0.936, "domain-2"),
        ("rsu-4", -145, 0, 0.924, "domain-2"),
        ("rsu-5", -150, 500, 0.912, "domain-3"),
        ("rsu-6", 200, -500, 0.900, "domain-3"),
        ("rsu-7", -500, 150, 0.900, "domain-3"),
        ("rsu-8", 500, -150, 0.900, "domain-3"),
    ]


def test_frozen_method_b_evidence_config_is_loaded_from_dataset_b():
    config = load_config("results/urban_roundabout_campaign_corrected_final/effective_config.json")
    assert (config.weights.C, config.weights.rho, config.weights.F,
            config.weights.Q, config.weights.eta) == (
        0.3652673861753211, 0.16195260151983162, 0.06370517641034751,
        0.40608957775126925, 0.0029852581432305157,
    )
    assert config.policies["mixed"].required_modalities == 1
    assert config.detector.case_window_seconds == 15


def test_final_primary_configuration_preserves_frozen_evidence_rules():
    from vpuft.final_rsu8 import build_primary_original_evidence_config

    frozen = load_config("results/urban_roundabout_campaign_corrected_final/effective_config.json")
    final = build_primary_original_evidence_config()
    assert final.pbft.validators == tuple(f"rsu-{index}" for index in range(1, 6))
    assert final.pbft.max_byzantine == 1
    assert final.pbft.resolved_quorum == 4
    assert final.distributed_extension.sensing_only_rsu_ids == ("rsu-6", "rsu-7", "rsu-8")
    assert final.distributed_extension.coordinator_strategy == "first_observer_then_hash"
    assert final.simulation.rsu_count == 8
    assert final.weights == frozen.weights
    assert final.policies == frozen.policies
    assert final.detector == frozen.detector
    assert final.network == frozen.network
