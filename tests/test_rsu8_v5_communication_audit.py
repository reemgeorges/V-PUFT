from dataclasses import replace

from scripts.audit_rsu8_v5_communication import (
    audit_messages, build_variant_config, decision_differences, select_bounded_cases,
)
from scripts.run_rsu8_v5_rebaseline import build_v5_baseline
from vpuft.domain import NetworkMessage


def _message(kind: str, *, size: int, retry: int = 0) -> NetworkMessage:
    return NetworkMessage(
        message_id=f"m-{kind}-{retry}", message_type=kind,
        sender="rsu-1", receiver="rsu-2", case_id="case-1", sent_at=0.0,
        size_bytes=size, delivered_at=0.01, dropped=False, retransmission=retry,
    )


def test_message_audit_counts_attempts_bytes_and_retries_without_double_counting():
    rows = audit_messages([
        _message("EVIDENCE_ANNOUNCEMENT", size=704),
        _message("EVIDENCE_ANNOUNCEMENT", size=704, retry=1),
        _message("EVIDENCE_ANNOUNCEMENT_RECEIPT", size=256),
        _message("PREPARE", size=128),
    ], original_evidence_items=2, case_count=1)
    assert rows["total_attempts"] == 4
    assert rows["total_bytes"] == 1792
    assert rows["retry_attempts"] == 1
    assert rows["per_type"]["EVIDENCE_ANNOUNCEMENT"]["attempts"] == 2
    assert rows["per_type"]["EVIDENCE_ANNOUNCEMENT"]["retry_attempts"] == 1
    assert rows["messages_per_case"] == 4
    assert rows["messages_per_original_evidence_item"] == 2


def test_v4_and_v5_variants_keep_distinct_membership_and_security_profiles():
    base = build_v5_baseline(profile="signed_evidence_availability")
    v4 = build_variant_config(base, "v4_reference")
    v5_simple = build_variant_config(base, "v5_without_availability")
    v5_full = build_variant_config(base, "v5_full_availability")
    assert v4.pbft.validators == ("rsu-1", "rsu-2", "rsu-3", "rsu-4")
    assert v4.pbft.resolved_quorum == 3
    assert v5_simple.pbft.validators == v5_full.pbft.validators == base.pbft.validators
    assert v5_simple.pbft.resolved_quorum == v5_full.pbft.resolved_quorum == 4
    assert not v4.distributed_extension.evidence_availability_enabled
    assert not v5_simple.distributed_extension.evidence_availability_enabled
    assert v5_full.distributed_extension.evidence_availability_enabled
    assert v5_simple.weights == v5_full.weights == v4.weights
    assert v5_simple.policies == v5_full.policies == v4.policies
    assert v5_simple.detector == v5_full.detector == v4.detector


def test_primary_original_evidence_variant_keeps_historical_handling():
    signed = build_v5_baseline(profile="signed_evidence_availability")
    primary = build_variant_config(signed, "v5_primary_original_evidence")
    assert primary == build_v5_baseline()
    assert not primary.distributed_extension.evidence_availability_enabled
    assert primary.pbft.resolved_quorum == 4


def test_bounded_case_selection_is_deterministic_and_contains_both_truth_classes():
    from types import SimpleNamespace

    cases = [
        SimpleNamespace(case_id="b", opened_at=15.0, ground_truth_malicious=False),
        SimpleNamespace(case_id="a", opened_at=0.0, ground_truth_malicious=True),
        SimpleNamespace(case_id="c", opened_at=15.0, ground_truth_malicious=False),
    ]
    assert [case.case_id for case in select_bounded_cases(cases, 2)] == ["a", "b"]


def test_decision_diff_detects_identity_preserving_classification_change():
    left = [{"case_id": "case-1", "committed": True, "new_state": "revoked"}]
    right = [{"case_id": "case-1", "committed": False, "new_state": "trusted"}]
    assert decision_differences(left, right) == [{
        "case_id": "case-1", "left": {"committed": True, "new_state": "revoked"},
        "right": {"committed": False, "new_state": "trusted"},
    }]
