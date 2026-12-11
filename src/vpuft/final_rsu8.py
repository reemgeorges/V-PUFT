"""Frozen primary-original-evidence configuration for the final C8 study."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .config import ResearchConfig, load_config


FROZEN_DATASET_B_CONFIG = (
    Path(__file__).resolve().parents[2]
    / "results/urban_roundabout_campaign_corrected_final/effective_config.json"
)
VALIDATORS = tuple(f"rsu-{index}" for index in range(1, 6))
SENSING_ONLY = ("rsu-6", "rsu-7", "rsu-8")
MEMBERSHIP_EPOCH = "final-rsu8-primary-original-evidence-v1"


def build_primary_original_evidence_config() -> ResearchConfig:
    """Change only fixed RSU8 membership and sensor count from Dataset B."""
    frozen = load_config(FROZEN_DATASET_B_CONFIG)
    final = replace(
        frozen,
        pbft=replace(frozen.pbft, validators=VALIDATORS, max_byzantine=1,
                     quorum_size=4, membership_epoch=MEMBERSHIP_EPOCH),
        distributed_extension=replace(
            frozen.distributed_extension,
            sensing_only_rsu_ids=SENSING_ONLY,
            coordinator_strategy="first_observer_then_hash",
        ),
        simulation=replace(frozen.simulation, rsu_count=8),
    )
    final.validate()
    for field in ("weights", "policies", "detector", "network"):
        if getattr(final, field) != getattr(frozen, field):
            raise RuntimeError(f"Frozen Dataset B scientific field changed: {field}")
    return final


def build_hrw_ps_config() -> ResearchConfig:
    """Use the frozen C8 baseline with HRW assignment enabled."""
    baseline = build_primary_original_evidence_config()
    result = replace(baseline, distributed_extension=replace(
        baseline.distributed_extension, coordinator_strategy="hrw_primary_standby"))
    result.validate()
    return result
