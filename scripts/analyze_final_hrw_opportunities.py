"""Reuse verified A0/A1 opportunities and evaluate final A2 saved decisions."""
from __future__ import annotations

import csv
import gzip
import json
from collections import defaultdict
from pathlib import Path

from sensitivity_opportunities import build_base_emission_times, evaluate_attack_opportunities

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_hrw_ps_closure_v1"
OLD = ROOT / "results" / "final_rsu8_hrw_campaign"
OUTPUT = OUT / "FINAL_FIXED_OPPORTUNITIES.csv"


def load_trace(trace: dict):
    location = Path(trace["path"])
    if not location.is_dir():
        raise FileNotFoundError(location)
    with gzip.open(location / "generated_messages.csv.gz", "rt", encoding="utf-8", newline="") as handle:
        attacks = [row for row in csv.DictReader(handle) if row["ground_truth_malicious"].lower() == "true"]
    with gzip.open(location / "mobility_trace.csv.gz", "rt", encoding="utf-8", newline="") as handle:
        emission_times = build_base_emission_times(csv.DictReader(handle), seed=int(trace["seed"]))
    observations = []
    with gzip.open(location / "shared_detection_trace.jsonl.gz", "rt", encoding="utf-8") as handle:
        for line in handle:
            event = json.loads(line)
            observations.append({k: event[k] for k in ("message_id", "detected_at", "seed", "vehicle_id", "case_id", "source_kind")})
    return attacks, emission_times, observations


def main():
    verification = json.loads((OUT / "FINAL_CELL_VERIFICATION.json").read_text(encoding="utf-8"))
    if verification["status"] != "PASS" or verification["verified_cells"] != 582:
        raise ValueError("Cell verification must pass first")
    with (OUT / "RUN_MANIFEST_COMPOSITE.csv").open(encoding="utf-8", newline="") as handle:
        manifest = list(csv.DictReader(handle))
    with (OLD / "FINAL_FIXED_OPPORTUNITIES.csv").open(encoding="utf-8", newline="") as handle:
        historical = {r["cell_id"]: r for r in csv.DictReader(handle)}
    groups = defaultdict(list)
    for row in manifest:
        groups[(int(row["density"]), int(row["seed"]))].append(row)
    trace_index = {(int(trace["density"]), int(trace["seed"])): trace for trace in json.loads((OUT / "TRACE_MANIFEST.json").read_text(encoding="utf-8"))["traces"]}
    if len(groups) != 50 or set(groups) != set(trace_index):
        raise ValueError("Trace manifest does not match the 50 shared trace groups")

    records = []
    for row in manifest:
        if row["architecture"] in ("A0", "A1"):
            reference = historical[row["cell_id"]]
            if reference["trace_hash"] != row["trace_hash"]:
                raise ValueError("Historical opportunity trace mismatch")
            records.append(reference)
    for index, key in enumerate(sorted(groups), 1):
        a2_rows = [row for row in groups[key] if row["architecture"] == "A2"]
        attacks, emission_times, observations = load_trace(trace_index[key])
        for row in a2_rows:
            cell = Path(row["output_dir"])
            with (cell / "decisions.json").open(encoding="utf-8") as handle:
                decisions = json.load(handle)
            result = evaluate_attack_opportunities(attacks, observations, decisions, emission_times, seed=key[1])
            records.append({**{field: row[field] for field in ("cell_id", "stage", "architecture", "density", "seed", "fault_profile", "sensitivity_factor", "sensitivity_level", "trace_hash")}, **result})
        print(f"Fixed opportunities {index}/50 trace groups", flush=True)
    if len(records) != 582:
        raise ValueError("Fixed opportunity coverage incomplete")
    temp = OUTPUT.with_suffix(".csv.tmp")
    with temp.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)
    temp.replace(OUTPUT)
    print(f"PASS: {len(records)} cells, {len(groups)} shared raw traces")


if __name__ == "__main__":
    main()
