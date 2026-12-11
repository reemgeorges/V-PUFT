from collections import Counter

from scripts.run_final_campaign import _cell_id, _effective_hash, _load_rows, _validate_matrix
from vpuft.final_cell_config import (
    REFERENCE_DELIVERY_TIMEOUT_SECONDS,
    REFERENCE_PROGRESS_TIMEOUT_SECONDS,
    build_effective_cell_config,
)


def test_all_582_preregistered_cells_have_valid_frozen_configurations():
    rows = _load_rows()
    _validate_matrix(rows)
    assert len(rows) == 582
    assert Counter(row["stage"] for row in rows) == {
        "primary": 150, "fault": 48, "freshness": 48,
        "required_sources": 48, "pdr": 48, "margin": 96,
        "recovery_timeout": 64, "weights": 80,
    }
    for row in rows:
        config, settings = build_effective_cell_config(row)
        assert config.pbft.resolved_quorum == 4
        assert tuple(config.pbft.validators) == tuple(f"rsu-{i}" for i in range(1, 6))
        assert len(_effective_hash(row)) == 64
        if row["architecture"] == "A2":
            assert settings is not None
            assert settings.recovery_enabled
        if row["stage"] == "margin":
            assert config.policies["benign"].margin_threshold == 0.50
            assert config.policies["mixed"].required_modalities == 1
        if row["stage"] == "recovery_timeout":
            scale = 0.5 if row["sensitivity_level"] == "0.5x" else 2.0
            assert settings.delivery_timeout_seconds == REFERENCE_DELIVERY_TIMEOUT_SECONDS * scale
            assert settings.progress_timeout_seconds == REFERENCE_PROGRESS_TIMEOUT_SECONDS * scale


def test_cell_identity_changes_with_code_config_or_trace():
    row = _load_rows()[0]
    effective = _effective_hash(row)
    baseline = _cell_id(row, "commit-a", effective, "campaign-a")
    assert baseline != _cell_id(row, "commit-b", effective, "campaign-a")
    assert baseline != _cell_id(row, "commit-a", "0" * 64, "campaign-a")
    other_trace = {**row, "trace_hash": "1" * 64}
    assert baseline != _cell_id(other_trace, "commit-a", effective, "campaign-a")
