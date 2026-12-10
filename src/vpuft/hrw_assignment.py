"""Deterministic HRW ranking for simulated certificate subjects.

The archived traces expose stable pseudonyms, not certificate serial numbers or
rotation events. A pseudonym therefore names one simulated certificate subject;
this module makes no claim about real certificate rotation.
"""

from __future__ import annotations

from hashlib import sha256


def canonical_subject_id(pseudonym: str) -> str:
    """Derive a label-independent simulated certificate identity."""
    if not isinstance(pseudonym, str) or not pseudonym:
        raise ValueError("Subject pseudonym must be a nonempty string")
    return "simulated-certificate:" + pseudonym


def canonical_encode(subject_id: str, validator_id: str) -> bytes:
    """Versioned UTF-8 length prefixes prevent ambiguous concatenations."""
    if not isinstance(subject_id, str) or not subject_id:
        raise ValueError("Subject ID must be a nonempty string")
    if not isinstance(validator_id, str) or not validator_id:
        raise ValueError("Validator ID must be a nonempty string")
    parts = (subject_id.encode("utf-8"), validator_id.encode("utf-8"))
    return b"VPUFT-HRW-PS-v1\x00" + b"".join(
        len(part).to_bytes(4, "big") + part for part in parts
    )


def rank_validators(subject_id: str, validators: tuple[str, ...]) -> tuple[str, ...]:
    """Return descending SHA-256 HRW score, breaking ties by validator ID."""
    if len(validators) < 2:
        raise ValueError("HRW-PS requires at least two validators")
    if len(set(validators)) != len(validators):
        raise ValueError("HRW-PS requires distinct validator IDs")
    scores = {validator: sha256(canonical_encode(subject_id, validator)).digest()
              for validator in validators}
    return tuple(sorted(validators, key=lambda validator: (-int.from_bytes(
        scores[validator], "big"), validator)))
