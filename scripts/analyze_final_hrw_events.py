"""Measure per-activation recovery and duplicate processing for final A2 cells."""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from analyze_hrw_recovery_diagnostic import analyze_events

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_hrw_ps_closure_v1"


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_csv(path: Path, records: list[dict]) -> None:
    columns = list(dict.fromkeys(key for row in records for key in row))
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(records)
    temporary.replace(path)


def ratio(a, b):
    return a / b if b else None


def main() -> None:
    with (OUT / "RUN_MANIFEST_COMPOSITE.csv").open(newline="", encoding="utf-8") as handle:
        manifest = list(csv.DictReader(handle))
    rows = [r for r in manifest if r["architecture"] == "A2"]
    if len(rows) != 258 or any(r["source_campaign"] != "corrected_hrw_ps_closure_v1" for r in rows):
        raise ValueError("Final A2 matrix is incomplete")
    per_cell, activations = [], []
    for index, row in enumerate(rows, 1):
        cell = Path(row["output_dir"])
        events = load(cell / "diagnostic_events.json")
        extension = load(cell / "extension_metrics.json")
        result = analyze_events(events, extension)
        counts = {k: v for k, v in result.items() if not isinstance(v, dict)}
        valid_outcomes = [e["outcome_latency_seconds"] for e in events
                          if e["event"] == "recovery_outcome" and
                          e["outcome_latency_seconds"] is not None and
                          e["outcome_latency_seconds"] >= 0]
        counts["outcome_precedes_activation"] = sum(
            e["event"] == "recovery_outcome" and
            e["outcome_latency_seconds"] is not None and
            e["outcome_latency_seconds"] < 0 for e in events)
        counts["mean_outcome_latency_ms"] = (
            1000 * sum(valid_outcomes) / len(valid_outcomes) if valid_outcomes else None)
        counts["qualification_failures_after_recovery"] = json.dumps(
            result["qualification_failures_after_recovery"], sort_keys=True)
        counts["recovery_triggers"] = json.dumps(result["recovery_triggers"], sort_keys=True)
        counts["recovery_success_rate"] = ratio(
            counts["recovery_collection_successes"], counts["recovery_activations"])
        per_cell.append({**{k: row[k] for k in ("cell_id", "stage", "density", "seed",
                                                 "fault_profile", "sensitivity_factor",
                                                 "sensitivity_level", "trace_hash")}, **counts})
        grouped = defaultdict(list)
        for event in events:
            if "activation_id" in event:
                grouped[event["activation_id"]].append(event)
        for activation_id, related in grouped.items():
            first = next((e for e in related if e["event"] == "recovery_activation"), None)
            if first is None:
                continue
            outcome = next((e for e in related if e["event"] == "recovery_outcome"), None)
            if outcome is None:
                raise ValueError(f"Missing recovery outcome: {activation_id}")
            requested = Counter((e["source_rsu"], ident)
                                for e in related if e["event"] == "recovery_request_sent"
                                for ident in e["attestation_ids"])
            returned = Counter((e["source_rsu"], ident)
                               for e in related if e["event"] == "recovery_response_delivered"
                               for ident in e["attestation_ids"])
            failed = any(e["event"] in {"recovery_request_failed", "recovery_response_failed"}
                         for e in related)
            processed = [e for e in related if e["event"] == "recovery_evidence_processing"]
            raw_outcome_latency = outcome["outcome_latency_seconds"]
            outcome_precedes_activation = (raw_outcome_latency is not None and
                                           raw_outcome_latency < 0)
            activations.append({
                "cell_id": row["cell_id"], "stage": row["stage"], "density": row["density"],
                "seed": row["seed"], "fault_profile": row["fault_profile"],
                "activation_id": activation_id, "case_id": first["case_id"],
                "subject_id": first["subject_id"], "trigger": first["trigger"],
                "activated_at_seconds": first["at"],
                "collection_succeeded": outcome["collection_succeeded"],
                "all_requested_returned": requested == returned and not failed,
                "recovery_success": bool(outcome["collection_succeeded"] and
                                         requested == returned and not failed),
                "collection_latency_seconds": outcome["collection_latency_seconds"],
                "outcome_latency_seconds": (None if outcome_precedes_activation
                                            else raw_outcome_latency),
                "outcome_precedes_activation": outcome_precedes_activation,
                "requested_ids": sum(requested.values()), "returned_ids": sum(returned.values()),
                "accepted_ids": sum(bool(e["accepted"]) for e in processed),
                "duplicate_rejected_ids": sum(not e["accepted"] for e in processed),
                "qe_qualified": outcome["qe_qualified"],
                "qualification_reason": outcome["qualification_reason"],
                "decision_reason": outcome["decision_reason"],
                "committed_revocation": outcome["committed_revocation"],
            })
        if index % 50 == 0:
            print(f"Event metrics {index}/258 cells", flush=True)
    write_csv(OUT / "FINAL_RECOVERY_EVENT_METRICS.csv", per_cell)
    write_csv(OUT / "FINAL_RECOVERY_ACTIVATIONS.csv", activations)
    with (OUT / "FINAL_COORDINATOR_RECOVERY.csv").open(newline="", encoding="utf-8") as handle:
        recovery = list(csv.DictReader(handle))
    by_id = {r["cell_id"]: r for r in per_cell}
    for row in recovery:
        if row["architecture"] == "A2":
            row.update(by_id[row["cell_id"]])
    write_csv(OUT / "FINAL_COORDINATOR_RECOVERY.csv", recovery)
    print(json.dumps({"status": "PASS", "a2_cells": len(per_cell),
                      "activation_rows": len(activations),
                      "activations": sum(r["recovery_activations"] for r in per_cell),
                      "successes": sum(r["recovery_collection_successes"] for r in per_cell)}))


if __name__ == "__main__":
    main()
