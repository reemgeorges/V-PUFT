from dataclasses import replace

import pytest

from vpuft.architectures.hrw_ps import DistributedHRWPSVPUFT
from vpuft.crypto import KeyRegistry
from vpuft.evidence import sign_attestation
from vpuft.final_rsu8 import build_hrw_ps_config
from vpuft.hrw_assignment import canonical_subject_id, rank_validators
from vpuft.hrw_recovery import HRWPSSettings
from vpuft.simulation import generate_scenario


def _run(profile: str):
    base = build_hrw_ps_config()
    config = replace(
        base,
        simulation=replace(base.simulation, cases_per_seed=1),
        network=replace(base.network, packet_delivery_ratio=1.0),
    )
    config.validate()
    keys = KeyRegistry(config.security.deterministic_master_seed)
    case = generate_scenario(config, keys, 710001).rsu_cases[0]
    primary = rank_validators(canonical_subject_id(case.pseudonym), config.pbft.validators)[0]
    settings = HRWPSSettings(fault_profile=profile, fault_target_validator_id=primary,
                            delivery_timeout_seconds=0.15,
                            progress_timeout_seconds=0.25)
    result = DistributedHRWPSVPUFT(config, keys, settings=settings).run([case], 710001)
    return case, result


@pytest.mark.parametrize("profile", ["coordinator_crash", "ack_then_stall", "transient_delay"])
def test_reactive_standby_collects_original_evidence_with_one_final_context(profile):
    case, result = _run(profile)
    assert len(result.decisions) == 1
    assert len({decision.case_id for decision in result.decisions}) == 1
    assert result.extension_metrics["hrw_recovery_activations"] == 1
    assert any(message.message_type == "HRW_RECOVERY_REQUEST" for message in result.messages)
    assert any(message.message_type == "HRW_RECOVERY_EVIDENCE" for message in result.messages)
    original_times = {att.observed_at for att in case.attestations}
    assert {row["observed_at"] for row in result.evidence_rows} <= original_times
    assert result.ledger_blocks <= 1


def test_normal_no_qe_is_progress_and_does_not_activate_standby():
    _, result = _run("normal")
    assert result.extension_metrics["hrw_recovery_activations"] == 0
    assert not any(message.message_type.startswith("HRW_RECOVERY") for message in result.messages)


def test_fault_profile_and_timeouts_are_validated():
    with pytest.raises(ValueError, match="fault profile"):
        HRWPSSettings(fault_profile="unknown").validate()
    with pytest.raises(ValueError, match="timeout"):
        HRWPSSettings(delivery_timeout_seconds=-1).validate()


def test_status_checks_stay_bound_to_their_own_case_window():
    base = build_hrw_ps_config()
    config = replace(base,
                     simulation=replace(base.simulation, cases_per_seed=2),
                     network=replace(base.network, packet_delivery_ratio=1.0))
    keys = KeyRegistry(config.security.deterministic_master_seed)
    cases = generate_scenario(config, keys, 710001).rsu_cases
    target = rank_validators(canonical_subject_id(cases[0].pseudonym),
                             config.pbft.validators)[0]
    result = DistributedHRWPSVPUFT(
        config, keys, settings=HRWPSSettings(
            fault_profile="ack_then_stall", fault_target_validator_id=target,
            delivery_timeout_seconds=0.15, progress_timeout_seconds=0.25)
    ).run(cases, 710001)
    opened = {case.case_id: case.opened_at for case in cases}
    queries = [message for message in result.messages
               if message.message_type == "HRW_STATUS_QUERY"]
    assert queries
    assert all(message.sent_at >= opened[message.case_id] + 15.25 - 1e-9
               for message in queries)
    assert 0 < result.extension_metrics["hrw_recovery_activations"] <= len(cases)


def test_acknowledged_deliberate_omission_remains_a_documented_limitation():
    base = build_hrw_ps_config()
    config = replace(base,
                     simulation=replace(base.simulation, cases_per_seed=1),
                     network=replace(base.network, packet_delivery_ratio=1.0))
    keys = KeyRegistry(config.security.deterministic_master_seed)
    case = generate_scenario(config, keys, 710001).rsu_cases[0]
    primary = rank_validators(canonical_subject_id(case.pseudonym), config.pbft.validators)[0]
    settings = HRWPSSettings(
        fault_profile="deliberate_omission", fault_target_validator_id=primary,
        delivery_timeout_seconds=0.15, progress_timeout_seconds=0.25)
    result = DistributedHRWPSVPUFT(config, keys, settings=settings).run([case], 710001)
    assert result.extension_metrics["hrw_deliberate_omissions"] == 1
    assert result.extension_metrics["hrw_recovery_activations"] == 0
    assert any(message.message_type == "HRW_EVIDENCE_ACK_PROGRESS"
               for message in result.messages)
    assert not any(message.message_type == "HRW_STATUS_QUERY"
                   for message in result.messages)
    assert len(result.evidence_rows) == len(case.attestations) - 1


def test_empty_no_qe_case_is_legitimate_progress_without_recovery():
    base = build_hrw_ps_config()
    config = replace(base, network=replace(base.network, packet_delivery_ratio=1.0))
    keys = KeyRegistry(config.security.deterministic_master_seed)
    case = generate_scenario(replace(config, simulation=replace(config.simulation, cases_per_seed=1)),
                             keys, 710001).rsu_cases[0]
    case.attestations.clear()
    result = DistributedHRWPSVPUFT(
        config, keys, settings=HRWPSSettings(
            delivery_timeout_seconds=0.15, progress_timeout_seconds=0.25)
    ).run([case], 710001)
    assert len(result.decisions) == 1
    assert not result.decisions[0].committed
    assert result.extension_metrics["hrw_recovery_activations"] == 0


def test_bounded_source_buffer_reports_overflow_instead_of_hiding_it():
    base = build_hrw_ps_config()
    config = replace(base,
                     simulation=replace(base.simulation, cases_per_seed=1),
                     network=replace(base.network, packet_delivery_ratio=1.0))
    keys = KeyRegistry(config.security.deterministic_master_seed)
    case = generate_scenario(config, keys, 710001).rsu_cases[0]
    original = case.attestations[0]
    case.add(sign_attestation(replace(original,
                                      attestation_id=original.attestation_id + "-buffer-extra"),
                              keys, original.source_id))
    primary = rank_validators(canonical_subject_id(case.pseudonym), config.pbft.validators)[0]
    result = DistributedHRWPSVPUFT(
        config, keys, settings=HRWPSSettings(
            fault_profile="coordinator_crash", fault_target_validator_id=primary,
            delivery_timeout_seconds=0.15, progress_timeout_seconds=0.25,
            local_buffer_limit=1)
    ).run([case], 710001)
    assert result.extension_metrics["hrw_buffer_overflow_attestations"] > 0
    assert result.extension_metrics["hrw_recovery_activations"] == 1


def _qualified_synthetic_case(config, keys):
    architecture = DistributedHRWPSVPUFT(config, keys)
    for case in generate_scenario(config, keys, 710001).rsu_cases:
        clean = architecture.sanitize_case(case)
        now = max(att.observed_at for att in clean.attestations)
        if architecture.engine.qualify(clean, now).qualified:
            return case
    raise AssertionError("No synthetic QE-qualified case found")


def test_one_offline_validator_preserves_four_vote_quorum_and_terminal_state():
    base = build_hrw_ps_config()
    config = replace(base,
                     simulation=replace(base.simulation, cases_per_seed=100, malicious_ratio=1.0),
                     network=replace(base.network, packet_delivery_ratio=1.0),
                     pbft=replace(base.pbft, validator_behaviors={"rsu-5": "offline"}))
    keys = KeyRegistry(config.security.deterministic_master_seed)
    case = _qualified_synthetic_case(config, keys)
    result = DistributedHRWPSVPUFT(config, keys).run([case], 710001)
    assert len(result.consensus) == 1
    assert result.consensus[0].committed
    assert result.consensus[0].commit_votes >= 4
    assert result.ledger_blocks == 1
    assert result.decisions[0].new_state.value == "revoked"


def test_two_offline_validators_cannot_be_treated_as_sufficient_quorum():
    base = build_hrw_ps_config()
    config = replace(base,
                     simulation=replace(base.simulation, cases_per_seed=100, malicious_ratio=1.0),
                     network=replace(base.network, packet_delivery_ratio=1.0),
                     pbft=replace(base.pbft, validator_behaviors={
                         "rsu-4": "offline", "rsu-5": "offline"}))
    keys = KeyRegistry(config.security.deterministic_master_seed)
    case = _qualified_synthetic_case(config, keys)
    result = DistributedHRWPSVPUFT(config, keys).run([case], 710001)
    assert len(result.consensus) == 1
    assert not result.consensus[0].committed
    assert result.ledger_blocks == 0
