"""Analyze only the separate 16-cell recovery diagnostic and frozen references."""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).resolve().parents[1]
DIAG = ROOT / "results" / "hrw_ps_recovery_diagnostic_v2"
FROZEN = ROOT / "results" / "final_rsu8_hrw_campaign"
CONSENSUS = {"PRE_PREPARE", "PREPARE", "COMMIT", "VIEW_CHANGE"}
LEDGER = {"LEDGER_REPLICATION", "STATE_RECOVERY"}


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def ratio(n, d):
    return n / d if d else None


def availability(cases, decisions):
    truth = {case["case_id"]: case["ground_truth_malicious"] for case in cases}
    eligible = [item for item in decisions if truth[item["case_id"]] and
                item["reason"] != "already_revoked_terminal_state"]
    qe = [item for item in eligible if item["qualified_at"] is not None]
    committed = [item for item in qe if item["committed"] and
                 item["new_state"] == "revoked"]
    return len(qe), len(committed), len(eligible) - len(qe), ratio(len(committed), len(qe))


def analyze_events(events, extension):
    grouped = {}
    for event in events:
        grouped.setdefault(event["event"], []).append(event)
    activations = grouped.get("recovery_activation", [])
    outcomes = grouped.get("recovery_outcome", [])
    requested_by_activation = {}
    returned_by_activation = {}
    failed_activations = set()
    for event in grouped.get("recovery_request_sent", []):
        requested_by_activation.setdefault(event["activation_id"], Counter()).update(
            (event["source_rsu"], attestation_id)
            for attestation_id in event["attestation_ids"])
    for event in grouped.get("recovery_response_delivered", []):
        returned_by_activation.setdefault(event["activation_id"], Counter()).update(
            (event["source_rsu"], attestation_id)
            for attestation_id in event["attestation_ids"])
    for event in (*grouped.get("recovery_request_failed", []),
                  *grouped.get("recovery_response_failed", [])):
        failed_activations.add(event["activation_id"])

    def complete_return(outcome):
        ident = outcome["activation_id"]
        return (outcome["collection_succeeded"] and ident not in failed_activations
                and requested_by_activation.get(ident, Counter())
                == returned_by_activation.get(ident, Counter()))
    if len(activations) != extension["hrw_recovery_activations"]:
        raise ValueError("Activation event count differs from saved counter")
    if {x["activation_id"] for x in activations} != {
            x["activation_id"] for x in outcomes} or len(outcomes) != len(activations):
        raise ValueError("Recovery outcomes are not one-to-one with activations")
    arrivals = grouped.get("evidence_arrival", [])
    seen = set()
    duplicate_arrivals = 0
    for event in arrivals:
        key = (event["case_id"], event["attestation_id"])
        duplicate_arrivals += key in seen
        seen.add(key)
    recovery_processing = grouped.get("recovery_evidence_processing", [])
    case_processing = grouped.get("case_evidence_processing", [])
    collection_latencies = [x["collection_latency_seconds"] for x in outcomes
                            if x["collection_latency_seconds"] is not None]
    outcome_latencies = [x["outcome_latency_seconds"] for x in outcomes
                         if x["outcome_latency_seconds"] is not None]
    return {
        "recovery_activations": len(activations),
        "recovery_collection_completions": sum(bool(x["collection_succeeded"]) for x in outcomes),
        "recovery_collection_successes": sum(complete_return(x) for x in outcomes),
        "recovery_qe_evaluated": sum(bool(x["qualification_evaluated"]) for x in outcomes),
        "recovery_qe_qualified": sum(x["qe_qualified"] is True for x in outcomes),
        "recovery_committed_revocations": sum(bool(x["committed_revocation"]) for x in outcomes),
        "mean_collection_latency_ms": 1000 * mean(collection_latencies) if collection_latencies else None,
        "mean_outcome_latency_ms": 1000 * mean(outcome_latencies) if outcome_latencies else None,
        "requested_evidence_ids": sum(len(x["attestation_ids"]) for x in
                                      grouped.get("recovery_request_sent", [])),
        "returned_evidence_ids": sum(len(x["attestation_ids"]) for x in
                                     grouped.get("recovery_response_delivered", [])),
        "recovery_evidence_accepted": sum(bool(x["accepted"]) for x in recovery_processing),
        "recovery_evidence_rejected_duplicate": sum(not x["accepted"] for x in recovery_processing),
        "evidence_arrivals": len(arrivals),
        "duplicate_arrivals": duplicate_arrivals,
        "duplicate_arrival_rate": ratio(duplicate_arrivals, len(arrivals)),
        "recovery_processing_attempts": len(recovery_processing),
        "duplicate_recovery_processing_rate": ratio(
            sum(not x["accepted"] for x in recovery_processing), len(recovery_processing)),
        "case_processing_attempts": len(case_processing),
        "duplicate_case_processing": sum(not x["accepted"] for x in case_processing),
        "duplicate_case_processing_rate": ratio(
            sum(not x["accepted"] for x in case_processing), len(case_processing)),
        "expired_at_case_processing": sum(bool(x["expired"]) for x in
                                        grouped.get("evidence_eligibility", [])),
        "qualification_failures_after_recovery": dict(Counter(
            x["qualification_reason"] for x in outcomes
            if x["qualification_evaluated"] and not x["qe_qualified"])),
        "recovery_triggers": dict(Counter(x["trigger"] for x in activations)),
    }


def main():
    with (DIAG / "RUN_MANIFEST.csv").open(newline="", encoding="utf-8") as handle:
        manifest = list(csv.DictReader(handle))
    if len(manifest) != 16 or any(x["status"] != "completed_verified" for x in manifest):
        raise ValueError("Diagnostic is not 16/16 verified")
    rows = []
    activation_rows = []
    for item in manifest:
        cell = Path(item["output_dir"])
        frozen = FROZEN / "cells" / item["reference_cell_id"]
        old_context, new_context = load(frozen / "RUN_CONTEXT.json"), load(cell / "RUN_CONTEXT.json")
        if (old_context["trace_hash"] != new_context["trace_hash"] or
                item["trace_hash"] != new_context["trace_hash"] or
                item["effective_config_hash"] != load(cell / "CELL_IDENTITY.json")["effective_config_hash"]):
            raise ValueError("Trace or configuration identity mismatch")
        old, new = load(frozen / "metrics.json"), load(cell / "metrics.json")
        old_cases, old_decisions = load(frozen / "cases.json"), load(frozen / "decisions.json")
        new_cases, new_decisions = load(cell / "cases.json"), load(cell / "decisions.json")
        messages, extension = load(cell / "messages.json"), load(cell / "extension_metrics.json")
        old_qe, old_committed, old_pre_qe, old_avail = availability(old_cases, old_decisions)
        new_qe, new_committed, new_pre_qe, new_avail = availability(new_cases, new_decisions)
        counts = Counter(message["message_type"] for message in messages)
        if len(messages) != new["messages_total"] or sum(x["size_bytes"] for x in messages) != new["bytes_total"]:
            raise ValueError("Attempted communication disagrees with metrics")
        events = load(cell / "diagnostic_events.json") if item["architecture"] == "A2" else []
        extra = analyze_events(events, extension) if events else {}
        if events:
            outcomes = {event["activation_id"]: event for event in events
                        if event["event"] == "recovery_outcome"}
            for event in events:
                if event["event"] != "recovery_activation":
                    continue
                activation_id = event["activation_id"]
                related = [entry for entry in events if entry.get("activation_id") == activation_id]
                outcome = outcomes[activation_id]
                requested = [entry for entry in related if entry["event"] == "recovery_request_sent"]
                returned = [entry for entry in related if entry["event"] == "recovery_response_delivered"]
                failed = any(entry["event"] in {"recovery_request_failed",
                                                      "recovery_response_failed"}
                             for entry in related)
                requested_ids = Counter((entry["source_rsu"], attestation_id)
                                        for entry in requested
                                        for attestation_id in entry["attestation_ids"])
                returned_ids = Counter((entry["source_rsu"], attestation_id)
                                       for entry in returned
                                       for attestation_id in entry["attestation_ids"])
                processed = [entry for entry in related if entry["event"] == "recovery_evidence_processing"]
                activation_rows.append({
                    "cell_id": item["cell_id"], "density": item["density"],
                    "seed": item["seed"], "fault_profile": item["fault_profile"],
                    "case_id": event["case_id"], "subject_id": event["subject_id"],
                    "activation_id": activation_id, "trigger": event["trigger"],
                    "activation_at": event["at"],
                    "collection_succeeded": outcome["collection_succeeded"],
                    "all_requested_returned": requested_ids == returned_ids and not failed,
                    "recovery_success": (outcome["collection_succeeded"] and
                                         requested_ids == returned_ids and not failed),
                    "qualification_evaluated": outcome["qualification_evaluated"],
                    "qe_qualified": outcome["qe_qualified"],
                    "qualification_reason": outcome["qualification_reason"],
                    "decision_reason": outcome["decision_reason"],
                    "committed_revocation": outcome["committed_revocation"],
                    "collection_latency_seconds": outcome["collection_latency_seconds"],
                    "outcome_latency_seconds": outcome["outcome_latency_seconds"],
                    "requested_ids": sum(len(x["attestation_ids"]) for x in requested),
                    "returned_ids": sum(len(x["attestation_ids"]) for x in returned),
                    "accepted_ids": sum(bool(x["accepted"]) for x in processed),
                    "duplicate_rejected_ids": sum(not x["accepted"] for x in processed),
                })
        row = {"architecture": item["architecture"], "density": item["density"],
               "seed": item["seed"], "fault_profile": item["fault_profile"],
               "trace_hash": item["trace_hash"], "effective_config_hash": item["effective_config_hash"],
               "old_cell_id": item["reference_cell_id"], "new_cell_id": item["cell_id"]}
        for prefix, metric, qe, committed, pre_qe, avail in (
                ("old", old, old_qe, old_committed, old_pre_qe, old_avail),
                ("new", new, new_qe, new_committed, new_pre_qe, new_avail)):
            for name in ("TP", "TN", "FP", "FN", "trust_precision",
                         "malicious_revocation_recall", "false_revocation_rate",
                         "trust_f1", "mcc", "messages_per_decision", "bytes_per_decision",
                         "latency_p95_ms", "packet_delivery_ratio", "ledger_blocks",
                         "ledger_consistency_delay_p95_ms", "consensus_success_rate",
                         "safety_violations"):
                row[prefix + "_" + name] = metric.get(name)
            row[prefix + "_initial_malicious_qe"] = qe
            row[prefix + "_committed_malicious_revocations"] = committed
            row[prefix + "_pre_qe_malicious"] = pre_qe
            row[prefix + "_decision_availability"] = avail
        row["new_consensus_overhead_ratio"] = ratio(sum(counts[t] for t in CONSENSUS), len(messages))
        row["new_ledger_overhead_ratio"] = ratio(sum(counts[t] for t in LEDGER), len(messages))
        old_messages = load(frozen / "messages.json")
        old_counts = Counter(message["message_type"] for message in old_messages)
        row["old_consensus_overhead_ratio"] = ratio(sum(old_counts[t] for t in CONSENSUS), len(old_messages))
        row["old_ledger_overhead_ratio"] = ratio(sum(old_counts[t] for t in LEDGER), len(old_messages))
        row.update(extra)
        rows.append(row)
    path = DIAG / "DIAGNOSTIC_METRICS.csv"
    staged = path.with_suffix(".csv.tmp")
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with staged.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    staged.replace(path)
    activation_path = DIAG / "RECOVERY_ACTIVATIONS.csv"
    activation_staged = activation_path.with_suffix(".csv.tmp")
    with activation_staged.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(activation_rows[0]))
        writer.writeheader()
        writer.writerows(activation_rows)
    activation_staged.replace(activation_path)
    provenance = {"diagnostic_cells": 16,
                  "implementation_commit": manifest[0]["code_commit"],
                  "frozen_commit": "3066e2d5822f94595aa7a7617a3e8bd2e0b645e1",
                  "manifest_sha256": hashlib.sha256((DIAG / "RUN_MANIFEST.csv").read_bytes()).hexdigest(),
                  "metrics_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                  "activations_sha256": hashlib.sha256(activation_path.read_bytes()).hexdigest(),
                  "analysis_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  "frozen_manifest_sha256": hashlib.sha256((FROZEN / "RUN_MANIFEST.csv").read_bytes()).hexdigest()}
    (DIAG / "DIAGNOSTIC_PROVENANCE.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Analyzed {len(rows)} verified diagnostic cells: {path}")


if __name__ == "__main__":
    main()
