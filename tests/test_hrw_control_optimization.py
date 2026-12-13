"""Source-visible progress ACKs may suppress only redundant status checks."""

from dataclasses import replace

import pytest

from vpuft.architectures.hrw_ps import DistributedHRWPSVPUFT
from vpuft.crypto import KeyRegistry
from vpuft.evidence import sign_attestation
from vpuft.final_rsu8 import build_hrw_ps_config
from vpuft.hrw_assignment import canonical_subject_id, rank_validators
from vpuft.hrw_recovery import HRWPSSettings
from vpuft.network import SimulatedTransport
from vpuft.simulation import generate_scenario


def _case(profile="normal", *, packet_delivery_ratio=1.0):
    base = build_hrw_ps_config()
    config = replace(base,
                     simulation=replace(base.simulation, cases_per_seed=1),
                     network=replace(base.network,
                                     packet_delivery_ratio=packet_delivery_ratio))
    keys = KeyRegistry(config.security.deterministic_master_seed)
    case = generate_scenario(config, keys, 710001).rsu_cases[0]
    primary = rank_validators(canonical_subject_id(case.pseudonym),
                              config.pbft.validators)[0]
    settings = HRWPSSettings(fault_profile=profile,
                            fault_target_validator_id=primary,
                            delivery_timeout_seconds=0.094,
                            progress_timeout_seconds=0.144)
    return config, keys, case, settings


def _run(profile="normal", *, packet_delivery_ratio=1.0):
    config, keys, case, settings = _case(
        profile, packet_delivery_ratio=packet_delivery_ratio)
    result = DistributedHRWPSVPUFT(config, keys, settings=settings).run([case], 710001)
    return case, result


def test_normal_and_legitimate_no_qe_progress_suppress_status_without_recovery():
    case, result = _run()
    assert result.decisions[0].case_id == case.case_id
    assert any(message.message_type == "HRW_EVIDENCE_ACK_PROGRESS"
               for message in result.messages)
    assert not any(message.message_type in {"HRW_STATUS_QUERY", "HRW_STATUS_RESPONSE"}
                   for message in result.messages)
    assert result.extension_metrics["hrw_recovery_activations"] == 0


def test_explicit_insufficient_qe_is_source_visible_progress():
    config, keys, case, settings = _case()
    original = case.attestations[0]
    nonlocal_attestation = replace(original, source_id="rsu-6",
                                   validator_rsu_id="rsu-6")
    case.attestations[:] = [sign_attestation(nonlocal_attestation, keys, "rsu-6")]
    result = DistributedHRWPSVPUFT(config, keys, settings=settings).run([case], 710001)
    assert not result.decisions[0].committed
    assert result.decisions[0].reason in {
        "insufficient_independent_evidence_diversity",
        "insufficient_weighted_margin", "no_fresh_valid_evidence",
    }
    assert any(message.message_type == "HRW_EVIDENCE_ACK_PROGRESS"
               for message in result.messages)
    assert not any(message.message_type == "HRW_STATUS_QUERY"
                   for message in result.messages)
    assert result.extension_metrics["hrw_recovery_activations"] == 0


@pytest.mark.parametrize("profile", ["coordinator_crash", "ack_then_stall",
                                        "transient_delay"])
def test_fault_still_activates_recovery_and_keeps_one_final_context(profile):
    case, result = _run(profile)
    assert len(result.decisions) == 1
    assert result.decisions[0].case_id == case.case_id
    assert result.extension_metrics["hrw_recovery_activations"] == 1
    assert result.extension_metrics["hrw_false_recovery_activations"] == 0
    assert any(message.message_type == "HRW_RECOVERY_REQUEST"
               for message in result.messages)
    if profile == "coordinator_crash":
        assert not any(message.message_type.startswith("HRW_EVIDENCE_ACK")
                       for message in result.messages)
    else:
        assert any(message.message_type == "HRW_EVIDENCE_ACK"
                   for message in result.messages)
        assert any(message.message_type == "HRW_STATUS_QUERY"
                   for message in result.messages)


def test_lost_ack_preserves_existing_bounded_suspicion_and_no_repeated_decision(monkeypatch):
    original = SimulatedTransport._keyed_rng

    class FixedDraw:
        def __init__(self, dropped):
            self.dropped = dropped

        def random(self):
            return 1.0 if self.dropped else 0.0

        def gauss(self, mu, _sigma):
            return mu

    def keyed(self, *, random_key, attempt, random_stream_seed=None):
        if random_key.startswith("hrw-evidence-ack:"):
            return FixedDraw(True)
        return FixedDraw(False)

    monkeypatch.setattr(SimulatedTransport, "_keyed_rng", keyed)
    case, result = _run(packet_delivery_ratio=0.98)
    assert any(message.message_type == "HRW_EVIDENCE_ACK_PROGRESS"
               and message.dropped for message in result.messages)
    assert result.extension_metrics["hrw_recovery_activations"] == 1
    assert result.extension_metrics["hrw_false_recovery_activations"] == 1
    assert len(result.decisions) == 1
    assert result.decisions[0].case_id == case.case_id
    assert result.ledger_blocks <= 1
    monkeypatch.setattr(SimulatedTransport, "_keyed_rng", original)
