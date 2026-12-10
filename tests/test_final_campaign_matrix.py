from collections import Counter


def test_approved_campaign_has_582_unique_c8_cells_and_all_six_factors():
    from vpuft.final_campaign_matrix import build_campaign_cells

    cells = build_campaign_cells()
    assert len(cells) == 582
    assert len({tuple(sorted(cell.items())) for cell in cells}) == 582
    assert {cell["layout"] for cell in cells} == {"C8"}
    assert Counter(cell["stage"] for cell in cells) == {
        "primary": 150, "fault": 48, "freshness": 48,
        "required_sources": 48, "pdr": 48, "margin": 96,
        "recovery_timeout": 64, "weights": 80,
    }
    assert {cell["sensitivity_factor"] for cell in cells if cell["sensitivity_factor"]} == {
        "freshness", "required_sources", "pdr", "margin", "recovery_timeout", "weights"
    }


def test_margin_and_weight_levels_match_preregistered_values():
    from vpuft.final_campaign_matrix import build_campaign_cells

    cells = build_campaign_cells()
    margin = [cell for cell in cells if cell["stage"] == "margin"]
    assert {cell["sensitivity_level"] for cell in margin} == {"-0.10", "-0.05", "+0.05", "+0.10"}
    assert {cell["architecture"] for cell in margin} == {"A0", "A1", "A2"}
    weights = [cell for cell in cells if cell["stage"] == "weights"]
    assert {cell["sensitivity_level"] for cell in weights} == {
        f"{name}:{shift}" for name in ("C", "rho", "F", "Q", "eta")
        for shift in ("-0.20", "+0.20")
    }
    assert {cell["architecture"] for cell in weights} == {"A0", "A2"}


def test_recovery_timeout_covers_normal_and_all_fault_profiles():
    from vpuft.final_campaign_matrix import build_campaign_cells

    cells = [cell for cell in build_campaign_cells() if cell["stage"] == "recovery_timeout"]
    assert {cell["architecture"] for cell in cells} == {"A2"}
    assert {cell["fault_profile"] for cell in cells} == {
        "normal", "coordinator_crash", "ack_then_stall", "transient_delay"
    }
    assert {cell["sensitivity_level"] for cell in cells} == {"0.5x", "2x"}
