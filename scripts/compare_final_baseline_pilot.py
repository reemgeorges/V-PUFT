"""Compare one clean C8 pilot with V5's preserved original-evidence profile."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path


METRIC_EXCLUSIONS = {"architecture", "runtime_seconds", "host_wall_seconds"}
DECISION_FIELDS = ("case_id", "vehicle_id", "committed", "previous_state", "new_state",
                   "reason", "detected_at", "qualified_at", "finalized_at", "ledger_available_at")
EVIDENCE_FIELDS = ("case_id", "observation_root_id", "source_id", "source_kind",
                   "validator_rsu_id", "administrative_domain_id", "geographic_cell",
                   "sensor_modality", "direction", "validity", "observed_at")


def comparable(value):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if str(value).lower() in {"true", "false"}:
        return str(value).lower() == "true"
    try:
        return float(value)
    except (ValueError, TypeError):
        return str(value)


def equal(actual, expected) -> bool:
    a, b = comparable(actual), comparable(expected)
    if isinstance(a, float) and isinstance(b, float):
        return math.isclose(a, b, rel_tol=1e-10, abs_tol=1e-8)
    return a == b


def compare(pilot: Path, reference: Path) -> dict:
    context = json.loads((pilot / "RUN_CONTEXT.json").read_text(encoding="utf-8"))
    architecture = {"A0": "C100", "A1": "Distributed"}[context["architecture"]]
    density, seed = int(context["density"]), int(context["seed"])
    mismatches = []
    output_hashes = json.loads((pilot / "OUTPUT_SHA256.json").read_text(encoding="utf-8"))
    for name, expected_hash in output_hashes.items():
        if hashlib.sha256((pilot / name).read_bytes()).hexdigest() != expected_hash:
            mismatches.append({"type": "pilot_output_sha256", "file": name})
    reference_context = json.loads((reference / "RUN_CONTEXT.json").read_text(encoding="utf-8"))
    if reference_context["security_profile"] != context["profile"]:
        mismatches.append({"type": "profile_mismatch"})
    trace_manifest = json.loads((Path(__file__).resolve().parents[1] /
                                 "results/final_rsu8_hrw_campaign/TRACE_MANIFEST.json").read_text(encoding="utf-8"))
    record = next(row for row in trace_manifest["traces"]
                  if row["density"] == density and row["seed"] == seed)
    if context["trace_hash"] != record["trace_hash"]:
        mismatches.append({"type": "trace_identity"})

    def selected(name: str, *, architecture_label: str = architecture) -> list[dict[str, str]]:
        rows = []
        with (reference / name).open(encoding="utf-8-sig", newline="") as stream:
            for row in csv.DictReader(stream):
                if (row.get("variant_id") == "baseline" and row.get("layout") == "C8"
                    and row.get("architecture") == architecture_label
                    and int(row["density"]) == density and int(row["seed"]) == seed):
                    rows.append(row)
        return rows

    metric_rows = selected("METRICS_BY_SEED.csv")
    if len(metric_rows) != 1:
        raise ValueError(f"Expected one historical metric row, got {len(metric_rows)}")
    historical = metric_rows[0]
    if historical["trace_sha256"] != record["input_source_sha256"]["shared_detection_trace.jsonl.gz"]:
        mismatches.append({"type": "historical_trace_hash"})
    metrics = json.loads((pilot / "metrics.json").read_text(encoding="utf-8"))
    metric_checks = 0
    for key, value in metrics.items():
        if key in METRIC_EXCLUSIONS or key not in historical:
            continue
        metric_checks += 1
        if not equal(value, historical[key]):
            mismatches.append({"type": "metric", "field": key,
                               "pilot": value, "historical": historical[key]})

    historical_decisions = {row["case_id"]: row for row in selected("CASE_DECISIONS.csv")}
    decisions = json.loads((pilot / "decisions.json").read_text(encoding="utf-8"))
    pilot_decisions = {row["case_id"]: row for row in decisions}
    if len(pilot_decisions) != len(decisions) or set(pilot_decisions) != set(historical_decisions):
        mismatches.append({"type": "case_id_universe", "pilot": len(pilot_decisions),
                           "historical": len(historical_decisions)})
    decision_checks = 0
    for case_id in set(pilot_decisions) & set(historical_decisions):
        p, h = pilot_decisions[case_id], historical_decisions[case_id]
        for field in DECISION_FIELDS:
            decision_checks += 1
            if not equal(p.get(field), h.get(field)):
                mismatches.append({"type": "decision", "case_id": case_id,
                                   "field": field, "pilot": p.get(field), "historical": h.get(field)})
    cases = {row["case_id"]: row for row in json.loads((pilot / "cases.json").read_text(encoding="utf-8"))}
    for case_id in set(cases) & set(historical_decisions):
        if not equal(cases[case_id]["ground_truth_malicious"],
                     historical_decisions[case_id]["ground_truth_malicious"]):
            mismatches.append({"type": "case_truth", "case_id": case_id})
    first_qualifications = {}
    for row in json.loads((pilot / "qualifications.json").read_text(encoding="utf-8")):
        first_qualifications.setdefault(row["case_id"], []).append(row)
    qualification_checks = 0
    for case_id, h in historical_decisions.items():
        attempts = first_qualifications.get(case_id, [])
        first = min(attempts, key=lambda row: row["time"]) if attempts else None
        qualification_checks += 1
        if first is None:
            if equal(h["qualification_recorded"], 1):
                mismatches.append({"type": "qualification_missing", "case_id": case_id})
        elif (not equal(first["qualified"], h["first_qe_qualified"])
              or not equal(first["reason"], h["first_qe_reason"])):
            mismatches.append({"type": "first_qualification", "case_id": case_id,
                               "pilot": first, "historical": h["first_qe_reason"]})

    def evidence_key(row):
        return tuple(comparable(row.get(field)) for field in EVIDENCE_FIELDS)

    evidence_architecture = ("centralized_vpuft" if architecture == "C100"
                             else "distributed_rsu_vpuft_extension")
    historical_evidence = selected("CASE_EVIDENCE_DIVERSITY.csv",
                                   architecture_label=evidence_architecture)
    pilot_evidence = json.loads((pilot / "evidence.json").read_text(encoding="utf-8"))
    historical_keys = sorted(map(str, map(evidence_key, historical_evidence)))
    pilot_keys = sorted(map(str, map(evidence_key, pilot_evidence)))
    if historical_keys != pilot_keys:
        mismatches.append({"type": "delivered_evidence", "pilot_rows": len(pilot_keys),
                           "historical_rows": len(historical_keys)})
    return {
        "status": "PASS" if not mismatches else "FAIL",
        "architecture": context["architecture"], "density": density, "seed": seed,
        "pilot_code_commit": context["code_commit"],
        "metric_checks": metric_checks, "decision_checks": decision_checks,
        "qualification_checks": qualification_checks,
        "delivered_evidence_rows": len(pilot_evidence),
        "mismatches": mismatches,
        "scope": "single matched baseline pilot; does not by itself establish full campaign equivalence",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pilot", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = compare(args.pilot, args.reference)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: result[key] for key in ("status", "architecture", "density", "seed",
                                                "metric_checks", "decision_checks", "qualification_checks",
                                                "delivered_evidence_rows")}))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
