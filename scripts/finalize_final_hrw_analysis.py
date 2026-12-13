"""Join raw-trace opportunity results and aggregate the six frozen factors."""
from __future__ import annotations

import csv
import hashlib
import json
import random
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_hrw_ps_closure_v1"
OPP_KEYS = ("attack_message_opportunities", "observed_attack_messages", "successfully_detected_attack_messages", "protected_attack_messages", "opportunity_detection_recall", "protected_opportunity_fraction")


def load(name):
    with (OUT / name).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def save(name, rows):
    if not rows:
        raise ValueError(f"Empty {name}")
    path = OUT / name
    temp = path.with_suffix(path.suffix + ".tmp")
    columns = list(dict.fromkeys(key for row in rows for key in row))
    with temp.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)
    temp.replace(path)


def safe_ratio(a, b):
    return a / b if b else None


def main():
    opportunities = {row["cell_id"]: row for row in load("FINAL_FIXED_OPPORTUNITIES.csv")}
    if len(opportunities) != 582:
        raise ValueError("Fixed opportunity results must cover all 582 cells")
    metrics = load("FINAL_METRICS_BY_SEED.csv")
    if len(metrics) != 582 or set(opportunities) != {row["cell_id"] for row in metrics}:
        raise ValueError("Opportunity identity mismatch")
    for row in metrics:
        opp = opportunities[row["cell_id"]]
        if row["trace_hash"] != opp["trace_hash"]:
            raise ValueError("Opportunity trace mismatch")
        row.update({key: opp[key] for key in OPP_KEYS})
    save("FINAL_METRICS_BY_SEED.csv", metrics)

    primary = [row for row in metrics if row["stage"] == "primary"]
    summary = load("FINAL_ARCHITECTURE_SUMMARY.csv")
    for aggregate in summary:
        matching = [row for row in primary if row["architecture"] == aggregate["architecture"] and (aggregate["density"] == "all" or row["density"] == aggregate["density"])]
        attacks = sum(int(row["attack_message_opportunities"]) for row in matching)
        detected = sum(int(row["successfully_detected_attack_messages"]) for row in matching)
        protected = sum(int(row["protected_attack_messages"]) for row in matching)
        aggregate.update({"fixed_attack_opportunities": attacks, "fixed_detected_attack_messages": detected, "fixed_protected_attack_messages": protected, "pooled_fixed_opportunity_detection": safe_ratio(detected, attacks), "pooled_fixed_opportunity_protection": safe_ratio(protected, attacks), "mean_seed_fixed_opportunity_detection": mean(float(row["opportunity_detection_recall"]) for row in matching), "mean_seed_fixed_opportunity_protection": mean(float(row["protected_opportunity_fraction"]) for row in matching)})
    save("FINAL_ARCHITECTURE_SUMMARY.csv", summary)

    sensitivity = load("FINAL_SENSITIVITY_SUMMARY.csv")
    by_id = {row["cell_id"]: row for row in metrics}
    for row in sensitivity:
        target = by_id[row["cell_id"]]
        reference = by_id[row["reference_cell_id"]]
        for key in ("opportunity_detection_recall", "protected_opportunity_fraction"):
            row[f"value_{key}"] = target[key]
            row[f"reference_{key}"] = reference[key]
            row[f"difference_{key}"] = float(target[key]) - float(reference[key])
    save("FINAL_SENSITIVITY_SUMMARY.csv", sensitivity)

    groups = defaultdict(list)
    for row in sensitivity:
        groups[(row["stage"], row["sensitivity_level"], row["architecture"], row["density"], row["fault_profile"])].append(row)
    aggregates = []
    measures = ("malicious_revocation_recall", "false_revocation_rate", "latency_p95_ms", "messages_per_decision", "bytes_per_decision", "packet_delivery_ratio", "decision_availability", "opportunity_detection_recall", "protected_opportunity_fraction")
    for key, rows in sorted(groups.items()):
        stage, level, architecture, density, fault = key
        record = {"factor": stage, "level": level, "architecture": architecture, "density": density, "fault_profile": fault, "cells": len(rows)}
        for measure in measures:
            values = [float(row[f"value_{measure}"]) for row in rows if row[f"value_{measure}"] not in ("", None)]
            refs = [float(row[f"reference_{measure}"]) for row in rows if row[f"reference_{measure}"] not in ("", None)]
            diffs = [float(row[f"difference_{measure}"]) for row in rows if row[f"difference_{measure}"] not in ("", None)]
            record[f"mean_{measure}"] = mean(values) if values else None
            record[f"mean_reference_{measure}"] = mean(refs) if refs else None
            record[f"mean_paired_difference_{measure}"] = mean(diffs) if diffs else None
        aggregates.append(record)
    save("FINAL_SENSITIVITY_AGGREGATES.csv", aggregates)

    paired = [row for row in load("FINAL_PAIRED_COMPARISONS.csv") if row["metric"] not in ("opportunity_detection_recall", "protected_opportunity_fraction")]
    for baseline in ("A0", "A1"):
        for density in (20, 40, 60, 80, 100):
            for measure in ("opportunity_detection_recall", "protected_opportunity_fraction"):
                differences = []
                for seed in range(710001, 710011):
                    a = next(row for row in primary if row["architecture"] == baseline and int(row["density"]) == density and int(row["seed"]) == seed)
                    b = next(row for row in primary if row["architecture"] == "A2" and int(row["density"]) == density and int(row["seed"]) == seed)
                    differences.append(float(b[measure]) - float(a[measure]))
                rng = random.Random(hashlib.sha256(f"{baseline}-{density}-{measure}".encode()).digest()[0])
                estimates = sorted(mean(rng.choice(differences) for _ in differences) for _ in range(5000))
                paired.append({"comparison": f"A2 minus {baseline}", "density": density, "metric": measure, "paired_seeds": len(differences), "mean_difference": mean(differences), "bootstrap_95_low": estimates[int(0.025 * (len(estimates) - 1))], "bootstrap_95_high": estimates[int(0.975 * (len(estimates) - 1))], "method": "paired seed bootstrap; 5000 resamples; percentile interval"})
    save("FINAL_PAIRED_COMPARISONS.csv", paired)

    provenance = json.loads((OUT / "FINAL_PROVENANCE_MANIFEST.json").read_text(encoding="utf-8"))
    provenance["finalizer_script_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    provenance["opportunity_script_sha256"] = hashlib.sha256((ROOT / "scripts" / "analyze_final_hrw_opportunities.py").read_bytes()).hexdigest()
    provenance["generated_at_utc"] = datetime.now(timezone.utc).isoformat()
    for name in ("FINAL_FIXED_OPPORTUNITIES.csv", "FINAL_METRICS_BY_SEED.csv", "FINAL_ARCHITECTURE_SUMMARY.csv", "FINAL_SENSITIVITY_SUMMARY.csv", "FINAL_SENSITIVITY_AGGREGATES.csv", "FINAL_PAIRED_COMPARISONS.csv"):
        provenance["artifacts"][name] = hashlib.sha256((OUT / name).read_bytes()).hexdigest()
    provenance["definitions"]["fixed_opportunities"] = "All emitted malicious message IDs from archived generated_messages; detection requires an observed matched case with committed revocation; protection requires an earlier first committed revocation"
    (OUT / "FINAL_PROVENANCE_MANIFEST.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validation = json.loads((OUT / "FINAL_VALIDATION_REPORT.json").read_text(encoding="utf-8"))
    validation["fixed_opportunities_raw_trace_cells"] = 582
    validation["fixed_opportunities_trace_groups"] = 50
    validation["six_factor_aggregate_rows"] = len(aggregates)
    validation["limitations"] = [item for item in validation["limitations"] if not item.startswith("Fixed Opportunity")]
    (OUT / "FINAL_VALIDATION_REPORT.json").write_text(json.dumps(validation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": "PASS", "opportunity_cells": 582, "sensitivity_aggregate_rows": len(aggregates), "factor_counts": dict(Counter(row["stage"] for row in sensitivity))}, indent=2))


if __name__ == "__main__":
    main()
