from dataclasses import asdict
from math import isclose

from vpuft.config import load_config


def frozen():
    return load_config("results/urban_roundabout_campaign_corrected_final/effective_config.json")


def test_margin_shift_changes_all_attack_policies_and_not_benign():
    from vpuft.final_sensitivity import shift_attack_margins

    base = frozen()
    changed = shift_attack_margins(base, -0.10)
    for name, policy in base.policies.items():
        expected = policy.margin_threshold if name == "benign" else policy.margin_threshold - 0.10
        assert isclose(changed.policies[name].margin_threshold, expected, abs_tol=1e-12)
        assert changed.policies[name].cryptographic_decisive == policy.cryptographic_decisive
        assert changed.policies[name].required_modalities == policy.required_modalities
    assert changed.weights == base.weights
    assert isclose(changed.policies["replay"].margin_threshold, 0.25, abs_tol=1e-12)


def test_weight_perturbation_preserves_unit_sum_and_exact_relative_change():
    from vpuft.final_sensitivity import perturb_weight

    base = frozen()
    original = asdict(base.weights)
    for name in original:
        for delta in (-0.20, 0.20):
            changed = perturb_weight(base, name, delta)
            new = asdict(changed.weights)
            assert isclose(new[name], original[name] * (1 + delta), abs_tol=1e-15)
            assert isclose(sum(new.values()), 1.0, abs_tol=1e-12)
            assert all(value >= 0 for value in new.values())
            expected_scale = (1 - new[name]) / (1 - original[name])
            for other in set(original) - {name}:
                assert isclose(new[other], original[other] * expected_scale, abs_tol=1e-15)
            assert base.weights == frozen().weights


def test_other_one_factor_variants_leave_unrelated_settings_fixed():
    from vpuft.final_sensitivity import set_freshness, set_position_sources, set_pdr

    base = frozen()
    fresh = set_freshness(base, 12.0)
    assert all(p.freshness_window_seconds == 12.0 for p in fresh.policies.values())
    assert fresh.detector.case_window_seconds == base.detector.case_window_seconds == 15.0
    sources = set_position_sources(base, 3)
    assert sources.policies["position_offset"].required_sources == 3
    assert all(sources.policies[name] == base.policies[name] for name in base.policies if name != "position_offset")
    pdr = set_pdr(base, 0.95)
    assert pdr.network.packet_delivery_ratio == 0.95
    assert pdr.network.base_latency_ms == base.network.base_latency_ms
    assert pdr.network.jitter_ms == base.network.jitter_ms
    assert pdr.network.max_retries == base.network.max_retries
