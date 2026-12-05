"""Compare saved full-cell C8 decisions without rewriting historical outputs."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from scripts.run_rsu8_rebaseline import atomic_json, sha


def load_cases(path: Path, architecture: str) -> dict[str, dict]:
    selected = {}
    with path.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if (row["variant_id"] != "baseline" or row["density"] != "20" or
                    row["seed"] != "710001" or row["layout"] != "C8" or
                    row["architecture"] != architecture):
                continue
            case_id = row["case_id"]
            if case_id in selected:
                raise RuntimeError(f"Duplicate decision identity: {case_id}")
            selected[case_id] = row
    if len(selected) != 121:
        raise RuntimeError(f"Expected 121 saved decisions in {path}; got {len(selected)}")
    return selected


def compare_cases(primary: dict[str, dict], other: dict[str, dict]) -> dict:
    common = primary.keys() & other.keys()
    truth_fields = ("ground_truth_malicious", "vehicle_id", "trace_sha256")
    identity_differences = sorted(case_id for case_id in common if any(
        primary[case_id].get(field) != other[case_id].get(field) for field in truth_fields
    ))
    classification_differences = sorted(case_id for case_id in common if
                                        primary[case_id]["predicted_revoked"] !=
                                        other[case_id]["predicted_revoked"])
    state_or_reason_differences = sorted(case_id for case_id in common if any(
        primary[case_id][field] != other[case_id][field]
        for field in ("committed", "new_state", "reason")
    ))
    return {"missing_case_ids": sorted(primary.keys() - other.keys()),
            "extra_case_ids": sorted(other.keys() - primary.keys()),
            "identity_or_truth_differences": identity_differences,
            "classification_differences": classification_differences,
            "state_or_reason_differences": state_or_reason_differences}


def analyze(primary_root: Path, signed_root: Path, v4_root: Path,
            protocol_audit: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    primary_file = primary_root / "CASE_DECISIONS.csv"
    signed_file = signed_root / "CASE_DECISIONS.csv"
    v4_file = v4_root / "CASE_DECISIONS.csv"
    primary = load_cases(primary_file, "Distributed")
    central = load_cases(primary_file, "C100")
    signed = load_cases(signed_file, "Distributed")
    v4 = load_cases(v4_file, "Distributed")
    audit = json.loads(protocol_audit.read_text(encoding="utf-8"))
    if not audit["pbft_membership_audit"]["all_membership_and_quorum_checks_passed"]:
        raise RuntimeError("Saved PBFT membership audit failed")
    if set(primary) != {decision["case_id"] for decision in audit["decisions"]}:
        raise RuntimeError("Protocol audit and full-cell decision identities differ")
    if any(primary[decision["case_id"]]["predicted_revoked"] !=
           str(int(decision["committed"] and decision["new_state"] == "revoked"))
           for decision in audit["decisions"]):
        raise RuntimeError("Protocol audit and full-cell decision classifications differ")
    record = {
        "case_count": len(primary),
        "input_sha256": {str(path): sha(path) for path in (primary_file, signed_file, v4_file, protocol_audit)},
        "primary_false_positive_case_ids": sorted(case_id for case_id, row in primary.items()
                                                   if row["ground_truth_malicious"] == "0" and
                                                   row["predicted_revoked"] == "1"),
        "primary_vs_c100": compare_cases(primary, central),
        "primary_vs_signed_extension": compare_cases(primary, signed),
        "primary_vs_v4_reference": compare_cases(primary, v4),
        "committed_consensus_count": len(audit["consensus"]),
        "pbft_membership_audit": audit["pbft_membership_audit"],
    }
    atomic_json(output, record)
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary-root", required=True, type=Path)
    parser.add_argument("--signed-root", required=True, type=Path)
    parser.add_argument("--v4-root", required=True, type=Path)
    parser.add_argument("--protocol-audit", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = analyze(args.primary_root, args.signed_root, args.v4_root,
                     args.protocol_audit, args.output)
    print(json.dumps({key: value for key, value in result.items() if key != "input_sha256"}, indent=2))


if __name__ == "__main__":
    main()
