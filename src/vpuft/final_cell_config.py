"""Frozen per-cell configuration for the preregistered Dataset C matrix."""

from __future__ import annotations

from dataclasses import replace

from .final_rsu8 import build_hrw_ps_config, build_primary_original_evidence_config
from .final_sensitivity import (
    perturb_weight, set_freshness, set_pdr, set_position_sources,
    shift_attack_margins,
)
from .hrw_recovery import HRWPSSettings


REFERENCE_DELIVERY_TIMEOUT_SECONDS = 0.094
REFERENCE_PROGRESS_TIMEOUT_SECONDS = 0.144


def build_effective_cell_config(cell: dict):
    """Return the research config and separate coordinator controls for a cell."""
    architecture = cell["architecture"]
    stage = cell["stage"]
    factor = cell.get("sensitivity_factor", "")
    level = cell.get("sensitivity_level", "baseline")
    fault = cell.get("fault_profile", "normal")
    if architecture not in {"A0", "A1", "A2"} or cell["layout"] != "C8":
        raise ValueError("Dataset C cell requires A0/A1/A2 on C8")
    config = (build_hrw_ps_config() if architecture == "A2"
              else build_primary_original_evidence_config())
    if architecture == "A0":
        config = replace(config, network=replace(
            config.network, central_backhaul_extra_latency_ms=100.0))
    if factor == "freshness":
        config = set_freshness(config, float(level.removesuffix("s")))
    elif factor == "required_sources":
        config = set_position_sources(config, int(level))
    elif factor == "pdr":
        config = set_pdr(config, float(level))
    elif factor == "margin":
        config = shift_attack_margins(config, float(level))
    elif factor == "weights":
        weight, delta = level.split(":", 1)
        config = perturb_weight(config, weight, float(delta))
    elif factor not in {"", "recovery_timeout"}:
        raise ValueError("Unregistered Dataset C sensitivity factor")
    if factor == "recovery_timeout" and architecture != "A2":
        raise ValueError("Recovery timeout sensitivity requires A2")
    if fault != "normal" and architecture == "A0":
        raise ValueError("Coordinator fault profile requires a distributed architecture")
    if fault not in {"normal", "coordinator_crash", "ack_then_stall", "transient_delay"}:
        raise ValueError("Unregistered Dataset C fault profile")
    scale = {"0.5x": 0.5, "2x": 2.0}.get(level, 1.0)
    settings = None
    if architecture == "A2" or fault != "normal":
        settings = HRWPSSettings(
            fault_profile=fault,
            fault_target_validator_id="rsu-1",
            delivery_timeout_seconds=REFERENCE_DELIVERY_TIMEOUT_SECONDS * scale,
            progress_timeout_seconds=REFERENCE_PROGRESS_TIMEOUT_SECONDS * scale,
        )
        settings.validate()
    config.validate()
    return config, settings
