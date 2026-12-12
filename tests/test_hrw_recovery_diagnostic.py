"""Directed correction and decision-neutral event-log regression tests."""

from dataclasses import replace

import pytest

from vpuft.architectures.hrw_ps import DistributedHRWPSVPUFT
from vpuft.crypto import KeyRegistry
from vpuft.evidence import sign_attestation, verify_attestation
from vpuft.final_rsu8 import build_hrw_ps_config
from vpuft.hrw_assignment import canonical_subject_id, rank_validators
from vpuft.hrw_recovery import HRWPSSettings
from vpuft.simulation import generate_scenario


def _three_source_case():
    base = build_hrw_ps_config()
    config = replace(base,
                     simulation=replace(base.simulation, cases_per_seed=1),
                     network=replace(base.network, packet_delivery_ratio=1.0))
    keys = KeyRegistry(config.security.deterministic_master_seed)
    original = generate_scenario(config, keys, 710001).rsu_cases[0]
    primary = rank_validators(canonical_subject_id(original.pseudonym),
                              config.pbft.validators)[0]
    case = replace(original, case_id="diagnostic-three-sources-32",
                   opened_at=15.0, attestations=[])
    template = original.attestations[0]
    for source, count in (("rsu-6", 15), ("rsu-7", 15), (primary, 2)):
        for index in range(count):
            att = replace(template,
                          attestation_id=f"att-{source}-{index}",
                          case_id=case.case_id,
                          observation_root_id=f"root-{source}-{index}",
                          source_id=source, validator_rsu_id=source,
                          observed_at=15.5)
            case.add(sign_attestation(att, keys, source))
    settings = HRWPSSettings(fault_profile="ack_then_stall",
                            fault_target_validator_id=primary,
                            delivery_timeout_seconds=0.094,
                            progress_timeout_seconds=0.144)
    return config, keys, case, settings


def test_three_delivered_recovery_responses_preserve_all_32_attestations():
    config, keys, case, settings = _three_source_case()
    result = DistributedHRWPSVPUFT(
        config, keys, settings=settings, diagnostic_events_enabled=True,
    ).run([case], 710001)
    assert len(case.attestations) == 32
    assert all(verify_attestation(att, keys) for att in case.attestations)
    assert len({att.attestation_id for att in case.attestations}) == 32
    assert len({att.observation_root_id for att in case.attestations}) == 32
    assert result.extension_metrics["hrw_recovery_activations"] == 1
    returned = [event for event in result.diagnostic_events
                if event["event"] == "recovery_response_delivered"]
    assert len(returned) == 3
    assert sorted(len(event["attestation_ids"]) for event in returned) == [2, 15, 15]
    processed = [event for event in result.diagnostic_events
                 if event["event"] == "recovery_evidence_processing"]
    assert len(processed) == 32
    assert {event["attestation_id"] for event in processed} == {
        att.attestation_id for att in case.attestations
    }
    assert all(event["accepted"] for event in processed)
    assert all(event["observed_at"] == 15.5 for event in processed)
    assert result.decisions[0].metadata["arrived_attestations"] == 32
    assert result.decisions[0].metadata["expired_evidence"] == 0
    assert len(result.evidence_rows) == 32


@pytest.mark.parametrize("profile", ["normal", "coordinator_crash", "ack_then_stall",
                                        "transient_delay"])
def test_instrumentation_does_not_change_decisions_or_traffic(profile):
    config, keys, case, settings = _three_source_case()
    settings = replace(settings, fault_profile=profile)
    plain = DistributedHRWPSVPUFT(config, keys, settings=settings).run([case], 710001)
    logged = DistributedHRWPSVPUFT(
        config, keys, settings=settings, diagnostic_events_enabled=True,
    ).run([case], 710001)
    assert plain.decisions == logged.decisions
    assert plain.messages == logged.messages
    assert plain.consensus == logged.consensus
    assert plain.evidence_rows == logged.evidence_rows
    assert plain.ledger_blocks == logged.ledger_blocks
    assert plain.extension_metrics == logged.extension_metrics
    assert not plain.diagnostic_events
    if profile != "normal":
        assert logged.diagnostic_events
