"""Analyze verified final composite cells without rerunning the simulator.

Every row is tied to the frozen manifest. Cells are read one at a time so this
postprocessing step can run on a host with limited free RAM.
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import math
import random
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_hrw_ps_closure_v1"
SIMULATION_COMMITS = {"A0": "96e874db0b5f0d9e091d8e22e54541ed7cda8e20",
                      "A1": "96e874db0b5f0d9e091d8e22e54541ed7cda8e20",
                      "A2": "fb3f752f87c3876143665126cece7097cc4a649c"}
CONSENSUS_TYPES = {"PRE_PREPARE", "PREPARE", "COMMIT", "VIEW_CHANGE"}
LEDGER_TYPES = {"LEDGER_REPLICATION", "STATE_RECOVERY"}
RECOVERY_TYPES = {"HRW_RECOVERY_EVIDENCE", "HRW_RECOVERY_REQUEST", "HRW_STATUS_RESPONSE", "HRW_STATUS_QUERY", "HRW_EVIDENCE_ACK", "HRW_EVIDENCE_ACK_PROGRESS", "FAULT_INJECTION_ACK"}
METRIC_KEYS = ("TP", "TN", "FP", "FN", "malicious_revocation_recall", "trust_precision", "trust_f1", "mcc", "false_revocation_rate", "latency_p95_ms", "packet_delivery_ratio", "messages_per_decision", "bytes_per_decision", "ledger_consistency_delay_p95_ms", "consensus_success_rate", "safety_violations")


def read_json(path: Path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def write_json(name: str, data):
    path = OUT / name
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(path)


def write_csv(name: str, rows: list[dict]):
    path = OUT / name
    if not rows:
        raise ValueError(f"No rows for {name}")
    columns = list(dict.fromkeys(key for row in rows for key in row))
    temp = path.with_suffix(path.suffix + ".tmp")
    with temp.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    temp.replace(path)


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def case_attack(case_id: str, evidence_by_case: dict[str, list[dict]]):
    """Use the inferred policy, never ground truth, to name a pathway."""
    names = {str(row.get("attack_type", "")) for row in evidence_by_case.get(case_id, [])}
    names.discard("")
    return next(iter(names)) if len(names) == 1 else ("mixed_inferred" if names else "unobserved")


def paired_ci(differences: list[float], *, seed: int):
    if not differences:
        return None, None
    if len(differences) == 1:
        return differences[0], differences[0]
    rng = random.Random(seed)
    estimates = sorted(mean(rng.choice(differences) for _ in differences) for _ in range(5000))
    return estimates[int(0.025 * (len(estimates) - 1))], estimates[int(0.975 * (len(estimates) - 1))]


def main():
    verification = read_json(OUT / "FINAL_CELL_VERIFICATION.json")
    if verification.get("status") != "PASS" or verification.get("verified_cells") != 582:
        raise ValueError("Full independent cell verification must pass first")
    manifest_path = OUT / "RUN_MANIFEST_COMPOSITE.csv"
    if hashlib.sha256(manifest_path.read_bytes()).hexdigest() != verification["run_manifest_sha256"]:
        raise ValueError("Manifest changed after independent verification")
    with manifest_path.open(encoding="utf-8", newline="") as handle:
        manifest = list(csv.DictReader(handle))
    if len(manifest) != 582 or any(row["status"] != "completed_verified" or row["code_commit"] != SIMULATION_COMMITS[row["architecture"]] for row in manifest):
        raise ValueError("Invalid frozen campaign manifest")

    seed_rows, availability_rows, communication_rows, recovery_rows = [], [], [], []
    attack_rows, confusion_rows = [], []
    primary_cases = defaultdict(Counter)
    primary_latencies = defaultdict(list)
    primary_by_key = {}
    attack_by_key = defaultdict(Counter)
    trace_index = {(int(t["density"]), int(t["seed"])): t for t in read_json(OUT / "TRACE_MANIFEST.json")["traces"]}
    truth_attack_cache = {}
    message_types_seen = set()

    for index, row in enumerate(manifest, 1):
        cell = Path(row["output_dir"])
        metrics = read_json(cell / "metrics.json")
        cases = read_json(cell / "cases.json")
        decisions = read_json(cell / "decisions.json")
        messages = read_json(cell / "messages.json")
        extension = read_json(cell / "extension_metrics.json")
        case_map = {case["case_id"]: case for case in cases}
        if len(case_map) != len(cases) or len(decisions) != len(cases):
            raise ValueError(f"Duplicate/missing cases in {row['cell_id']}")
        decision_map = {decision["case_id"]: decision for decision in decisions}
        if set(case_map) != set(decision_map):
            raise ValueError(f"Decision identity mismatch in {row['cell_id']}")
        if len(messages) != metrics["messages_total"] or sum(message["size_bytes"] for message in messages) != metrics["bytes_total"]:
            raise ValueError(f"Communication accounting mismatch in {row['cell_id']}")

        key = (row["architecture"], int(row["density"]), int(row["seed"]))
        common = {field: row[field] for field in ("cell_id", "stage", "architecture", "layout", "density", "seed", "fault_profile", "sensitivity_factor", "sensitivity_level", "trace_hash", "effective_config_hash", "source_campaign", "source_commit", "output_manifest_sha256")}
        identity = read_json(cell / "CELL_IDENTITY.json")
        common["sampled_peak_working_set_bytes"] = identity.get("resource_diagnostics", {}).get("sampled_peak_working_set_bytes")
        for field in METRIC_KEYS:
            common[field] = metrics.get(field)
        common.update({"case_count": metrics["case_count"], "security_cases_evaluated": metrics["security_cases_evaluated"], "messages_total": metrics["messages_total"], "bytes_total": metrics["bytes_total"], "ledger_blocks": metrics["ledger_blocks"], "excluded_post_revocation_cases": metrics["excluded_post_revocation_cases"]})
        if (metrics["TP"], metrics["TN"], metrics["FP"], metrics["FN"]) != (
            sum(bool(case_map[d["case_id"]]["ground_truth_malicious"]) and d["new_state"] == "revoked" and d["committed"] for d in decisions if d["reason"] != "already_revoked_terminal_state"),
            sum(not bool(case_map[d["case_id"]]["ground_truth_malicious"]) and not (d["new_state"] == "revoked" and d["committed"]) for d in decisions if d["reason"] != "already_revoked_terminal_state"),
            sum(not bool(case_map[d["case_id"]]["ground_truth_malicious"]) and d["new_state"] == "revoked" and d["committed"] for d in decisions if d["reason"] != "already_revoked_terminal_state"),
            sum(bool(case_map[d["case_id"]]["ground_truth_malicious"]) and not (d["new_state"] == "revoked" and d["committed"]) for d in decisions if d["reason"] != "already_revoked_terminal_state"),
        ):
            raise ValueError(f"Method B confusion mismatch in {row['cell_id']}")

        eligible = [d for d in decisions if case_map[d["case_id"]]["ground_truth_malicious"] and d["reason"] != "already_revoked_terminal_state"]
        initially_qe = [d for d in eligible if d["qualified_at"] is not None]
        committed = [d for d in initially_qe if d["committed"] and d["new_state"] == "revoked"]
        availability = {**common, "initially_qe_qualified_malicious_nonterminal": len(initially_qe), "committed_malicious_revocations": len(committed), "pre_qe_malicious_nonterminal": len(eligible) - len(initially_qe), "decision_availability": ratio(len(committed), len(initially_qe))}
        if len(committed) > len(initially_qe):
            raise ValueError(f"Availability denominator mismatch in {row['cell_id']}")
        availability_rows.append(availability)
        common.update({k: availability[k] for k in ("initially_qe_qualified_malicious_nonterminal", "committed_malicious_revocations", "pre_qe_malicious_nonterminal", "decision_availability")})

        by_type = defaultdict(lambda: [0, 0, 0])
        for message in messages:
            typ = message["message_type"]
            by_type[typ][0] += 1
            by_type[typ][1] += message["size_bytes"]
            by_type[typ][2] += int(bool(message["dropped"]))
        message_types_seen.update(by_type)
        for typ, (count, byte_count, drops) in by_type.items():
            communication_rows.append({**{k: common[k] for k in ("cell_id", "stage", "architecture", "density", "seed", "fault_profile", "sensitivity_factor", "sensitivity_level")}, "message_type": typ, "attempts": count, "bytes": byte_count, "dropped_attempts": drops, "attempts_per_case": ratio(count, len(cases)), "bytes_per_case": ratio(byte_count, len(cases)), "attempt_share": ratio(count, len(messages)), "byte_share": ratio(byte_count, metrics["bytes_total"])})
        for label, types in (("consensus", CONSENSUS_TYPES), ("ledger", LEDGER_TYPES), ("recovery_control", RECOVERY_TYPES)):
            count = sum(by_type[typ][0] for typ in types)
            byte_count = sum(by_type[typ][1] for typ in types)
            common[f"{label}_attempts"] = count
            common[f"{label}_bytes"] = byte_count
            common[f"{label}_overhead_attempt_ratio"] = ratio(count, len(messages))
            common[f"{label}_overhead_byte_ratio"] = ratio(byte_count, metrics["bytes_total"])

        ext = extension.get("extension_metrics", extension)
        recovery = {**{k: common[k] for k in ("cell_id", "stage", "architecture", "density", "seed", "fault_profile", "sensitivity_factor", "sensitivity_level", "decision_availability")}, **{k: v for k, v in ext.items() if isinstance(v, (int, float, str, bool)) and (k.startswith("hrw_") or k.startswith("fault_"))}}
        recovery.update({"recovery_message_attempts": sum(by_type[t][0] for t in RECOVERY_TYPES), "recovery_message_bytes": sum(by_type[t][1] for t in RECOVERY_TYPES), "evidence_forwarding_attempts": by_type["RSU_EVIDENCE_EXCHANGE"][0], "acknowledgment_attempts": by_type["HRW_EVIDENCE_ACK"][0] + by_type["HRW_EVIDENCE_ACK_PROGRESS"][0] + by_type["FAULT_INJECTION_ACK"][0], "progress_acknowledgment_attempts": by_type["HRW_EVIDENCE_ACK_PROGRESS"][0], "status_query_attempts": by_type["HRW_STATUS_QUERY"][0], "election_message_attempts": 0, "announcement_message_attempts": 0})
        recovery_rows.append(recovery)
        seed_rows.append(common)

        if row["stage"] == "primary":
            primary_by_key[key] = common
            group = (row["architecture"], int(row["density"]))
            for decision in decisions:
                case = case_map[decision["case_id"]]
                # Historical E2E P95 includes every decision carrying a
                # finalized_at timestamp, including terminal-state rows.
                if decision["finalized_at"] is not None:
                    duration_ms = 1000 * max(0.0, decision["finalized_at"] - case["opened_at"])
                    primary_latencies[group].append(duration_ms)
                    primary_latencies[(row["architecture"], "all")].append(duration_ms)
                if decision["reason"] == "already_revoked_terminal_state":
                    continue
                truth = bool(case["ground_truth_malicious"])
                predicted = decision["new_state"] == "revoked" and decision["committed"]
                classification = "TP" if truth and predicted else "FN" if truth else "FP" if predicted else "TN"
                primary_cases[group][classification] += 1
                primary_cases[(row["architecture"], "all")][classification] += 1
            trace_key = (int(row["density"]), int(row["seed"]))
            if trace_key not in truth_attack_cache:
                trace = trace_index[trace_key]
                attack_map = defaultdict(set)
                with gzip.open(Path(trace["path"]) / "shared_detection_trace.jsonl.gz", "rt", encoding="utf-8") as source:
                    for line in source:
                        event = json.loads(line)
                        attack_map[event["case_id"]].add(event["payload"]["ground_truth_case_attack_type"])
                truth_attack_cache[trace_key] = {case_id: sorted(names)[0] if len(names) == 1 else "mixed_ground_truth" for case_id, names in attack_map.items()}
            attack_map = truth_attack_cache[trace_key]
            for decision in decisions:
                if decision["reason"] == "already_revoked_terminal_state":
                    continue
                attack = attack_map.get(decision["case_id"], "unobserved")
                truth = bool(case_map[decision["case_id"]]["ground_truth_malicious"])
                predicted = decision["new_state"] == "revoked" and decision["committed"]
                label = "TP" if truth and predicted else "FN" if truth else "FP" if predicted else "TN"
                attack_by_key[(row["architecture"], int(row["density"]), attack)][label] += 1
        if index % 50 == 0:
            print(f"Analyzed {index}/582 cells", flush=True)

    if len(primary_by_key) != 150:
        raise ValueError("Primary matrix does not contain 150 unique paired cells")
    write_csv("FINAL_METRICS_BY_SEED.csv", seed_rows)
    write_csv("FINAL_DECISION_AVAILABILITY.csv", availability_rows)
    write_csv("FINAL_COMMUNICATION_BREAKDOWN.csv", communication_rows)
    write_csv("FINAL_COORDINATOR_RECOVERY.csv", recovery_rows)

    summaries = []
    for group, counts in sorted(primary_cases.items(), key=str):
        architecture, density = group
        matching = [r for r in seed_rows if r["stage"] == "primary" and r["architecture"] == architecture and (density == "all" or int(r["density"]) == density)]
        latencies = sorted(primary_latencies[group])
        pooled_p95 = float(np.percentile(latencies, 95)) if latencies else None
        record = {"architecture": architecture, "density": density, "seeds": len(matching), **{k: counts[k] for k in ("TP", "TN", "FP", "FN")}, "pooled_recall": ratio(counts["TP"], counts["TP"] + counts["FN"]), "pooled_precision": ratio(counts["TP"], counts["TP"] + counts["FP"]), "pooled_frr": ratio(counts["FP"], counts["FP"] + counts["TN"]), "pooled_p95_e2e_latency_ms": pooled_p95}
        for key in ("malicious_revocation_recall", "trust_f1", "mcc", "latency_p95_ms", "packet_delivery_ratio", "messages_per_decision", "bytes_per_decision", "decision_availability", "consensus_overhead_attempt_ratio", "ledger_overhead_attempt_ratio"):
            values = [float(r[key]) for r in matching if r[key] is not None]
            record[f"mean_seed_{key}"] = mean(values) if values else None
        record["pooled_decision_availability"] = ratio(sum(r["committed_malicious_revocations"] for r in matching), sum(r["initially_qe_qualified_malicious_nonterminal"] for r in matching))
        summaries.append(record)
    write_csv("FINAL_ARCHITECTURE_SUMMARY.csv", summaries)
    write_csv("FINAL_CONFUSION_MATRICES.csv", [{"architecture": a, "density": d, **{k: c[k] for k in ("TP", "TN", "FP", "FN")}} for (a, d), c in sorted(primary_cases.items(), key=str)])
    write_csv("FINAL_ATTACK_SUMMARY.csv", [{"architecture": a, "density": d, "ground_truth_case_attack_type": attack, **{k: c[k] for k in ("TP", "TN", "FP", "FN")}, "recall": ratio(c["TP"], c["TP"] + c["FN"]), "false_revocation_rate": ratio(c["FP"], c["FP"] + c["TN"])} for (a, d, attack), c in sorted(attack_by_key.items())])

    comparisons = []
    compare_metrics = ("malicious_revocation_recall", "false_revocation_rate", "latency_p95_ms", "messages_per_decision", "bytes_per_decision", "packet_delivery_ratio", "decision_availability")
    for baseline in ("A0", "A1"):
        for density in (20, 40, 60, 80, 100, "all"):
            seeds = range(710001, 710011)
            for metric in compare_metrics:
                differences = []
                for seed in seeds:
                    if density == "all":
                        continue  # all-density pooling would mix paired units
                    a = primary_by_key[(baseline, density, seed)]
                    b = primary_by_key[("A2", density, seed)]
                    if a["trace_hash"] != b["trace_hash"]:
                        raise ValueError("Paired trace mismatch")
                    if a[metric] is not None and b[metric] is not None:
                        differences.append(float(b[metric]) - float(a[metric]))
                if density == "all":
                    continue
                lo, hi = paired_ci(differences, seed=hashlib.sha256(f"{baseline}-{density}-{metric}".encode()).digest()[0])
                comparisons.append({"comparison": f"A2 minus {baseline}", "density": density, "metric": metric, "paired_seeds": len(differences), "mean_difference": mean(differences) if differences else None, "bootstrap_95_low": lo, "bootstrap_95_high": hi, "method": "paired seed bootstrap; 5000 resamples; percentile interval"})
    write_csv("FINAL_PAIRED_COMPARISONS.csv", comparisons)

    sensitivity = []
    baseline_lookup = {(r["architecture"], r["density"], r["seed"], r["fault_profile"]): r for r in seed_rows if r["stage"] in ("primary", "fault")}
    for row in seed_rows:
        if row["stage"] in ("primary", "fault"):
            continue
        key = (row["architecture"], row["density"], row["seed"], row["fault_profile"])
        reference = baseline_lookup.get(key)
        if reference is None:
            raise ValueError(f"Missing paired reference cell for {row['cell_id']}")
        if reference["trace_hash"] != row["trace_hash"]:
            raise ValueError(f"Sensitivity trace mismatch for {row['cell_id']}")
        data = {k: row[k] for k in ("cell_id", "stage", "architecture", "density", "seed", "fault_profile", "sensitivity_factor", "sensitivity_level", "trace_hash")}
        data["reference_cell_id"] = reference["cell_id"]
        for metric in compare_metrics:
            data[f"value_{metric}"] = row[metric]
            data[f"reference_{metric}"] = reference[metric]
            data[f"difference_{metric}"] = float(row[metric]) - float(reference[metric]) if row[metric] is not None and reference[metric] is not None else None
        sensitivity.append(data)
    if len(sensitivity) != 384 or Counter(r["stage"] for r in sensitivity) != Counter({"freshness": 48, "required_sources": 48, "pdr": 48, "margin": 96, "recovery_timeout": 64, "weights": 80}):
        raise ValueError("Incomplete six-factor sensitivity matrix")
    write_csv("FINAL_SENSITIVITY_SUMMARY.csv", sensitivity)

    artifact_names = ("FINAL_METRICS_BY_SEED.csv", "FINAL_DECISION_AVAILABILITY.csv", "FINAL_COMMUNICATION_BREAKDOWN.csv", "FINAL_COORDINATOR_RECOVERY.csv", "FINAL_ARCHITECTURE_SUMMARY.csv", "FINAL_CONFUSION_MATRICES.csv", "FINAL_ATTACK_SUMMARY.csv", "FINAL_PAIRED_COMPARISONS.csv", "FINAL_SENSITIVITY_SUMMARY.csv")
    provenance = {"campaign_id": verification["campaign_id"], "simulation_code_commits": SIMULATION_COMMITS, "analysis_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), "verified_manifest_sha256": verification["run_manifest_sha256"], "verified_cell_count": 582, "generated_at_utc": datetime.now(timezone.utc).isoformat(), "artifacts": {name: hashlib.sha256((OUT / name).read_bytes()).hexdigest() for name in artifact_names}, "definitions": {"method_b": "Terminal already_revoked cases excluded from TP/TN/FP/FN", "decision_availability": "Committed malicious revocations / initially QE-qualified malicious nonterminal cases; null for zero denominator", "communication": "Every message attempt counted, including drops and retransmissions; ratios have all attempts or all bytes as denominator", "paired_ci": "Paired bootstrap of 10 seed differences within each density, 5000 resamples"}}
    write_json("FINAL_PROVENANCE_MANIFEST.json", provenance)
    validation = {"status": "PASS", "verified_cells": 582, "stage_counts": dict(Counter(r["stage"] for r in manifest)), "primary_pairs": len(primary_by_key), "sensitivity_rows": len(sensitivity), "method_b_recomputed_per_cell": True, "message_and_byte_accounting_per_cell": True, "trace_matched_paired_cells": True, "simulation_code_commits": SIMULATION_COMMITS, "limitations": ["Fixed Opportunity metrics require separate verified raw trace postprocessing", "Historical A0/A1 outputs lack event-level recovery and duplicate instrumentation", "Coordinator election and announcement counts are structural zero because no such message types occur in saved outputs"]}
    write_json("FINAL_VALIDATION_REPORT.json", validation)
    print(json.dumps({"status": "PASS", "cells": len(seed_rows), "sensitivity": len(sensitivity), "communication_rows": len(communication_rows), "message_types": sorted(message_types_seen)}, indent=2))


if __name__ == "__main__":
    main()
