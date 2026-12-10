import pytest

from vpuft.hrw_assignment import canonical_encode, canonical_subject_id, rank_validators


VALIDATORS = ("rsu-1", "rsu-2", "rsu-3", "rsu-4", "rsu-5")


def test_assignment_is_deterministic_and_membership_limited():
    first = rank_validators("ps-abc", VALIDATORS)
    assert first == rank_validators("ps-abc", tuple(reversed(VALIDATORS)))
    assert len(first) == len(set(first)) == 5
    assert set(first) == set(VALIDATORS)
    assert first[0] != first[1]


def test_subject_identity_is_stable_across_windows_without_truth():
    subject = canonical_subject_id("ps-abc")
    assert subject == canonical_subject_id("ps-abc")
    assert rank_validators(subject, VALIDATORS) == rank_validators(subject, VALIDATORS)
    assert "case-" not in subject


def test_encoding_is_unambiguous_and_rejects_invalid_membership():
    assert canonical_encode("a\x00b", "c") != canonical_encode("a", "b\x00c")
    assert canonical_encode("α", "rsu-1") == canonical_encode("α", "rsu-1")
    with pytest.raises(ValueError, match="distinct"):
        rank_validators("subject", ("rsu-1", "rsu-1"))
    with pytest.raises(ValueError, match="two"):
        rank_validators("subject", ("rsu-1",))
    with pytest.raises(ValueError, match="empty"):
        canonical_subject_id("")
