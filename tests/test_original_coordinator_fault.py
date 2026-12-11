from dataclasses import replace

import pytest

from vpuft.architectures.distributed_extension import DistributedRSUExtendedVPUFT
from vpuft.architectures.original_fault import DistributedOriginalFaultVPUFT
from vpuft.crypto import KeyRegistry
from vpuft.final_rsu8 import build_primary_original_evidence_config
from vpuft.hrw_recovery import HRWPSSettings
from vpuft.simulation import generate_scenario


@pytest.mark.parametrize("profile", [
    "coordinator_crash", "ack_then_stall", "transient_delay"
])
def test_original_fault_targets_only_one_coordinator_function(profile):
    base = build_primary_original_evidence_config()
    config = replace(base,
                     simulation=replace(base.simulation, cases_per_seed=8),
                     network=replace(base.network, packet_delivery_ratio=1.0))
    keys = KeyRegistry(config.security.deterministic_master_seed)
    cases = generate_scenario(config, keys, 710001).rsu_cases
    original = DistributedRSUExtendedVPUFT(config, keys)
    target = original._select_coordinator(original.sanitize_case(cases[0]))
    settings = HRWPSSettings(
        fault_profile=profile, fault_target_validator_id=target,
        delivery_timeout_seconds=0.15, progress_timeout_seconds=0.25)
    result = DistributedOriginalFaultVPUFT(config, keys, settings=settings).run(cases, 710001)
    assert len(result.decisions) == len(cases)
    assert result.extension_metrics["writable_validator_replicas"] == 5
    affected = [decision for decision in result.decisions
                if decision.metadata.get("coordinator_function_failed")]
    if profile == "transient_delay":
        assert not affected
    else:
        assert affected
        assert all(decision.metadata["pre_qe_failure"] for decision in affected)
        assert all(decision.metadata["evidence_coordinator"] == target
                   for decision in affected)
    acks = [message for message in result.messages
            if message.message_type == "FAULT_INJECTION_ACK"]
    assert bool(acks) == (profile == "ack_then_stall")
    assert not any(message.message_type.startswith("HRW_") for message in result.messages)
