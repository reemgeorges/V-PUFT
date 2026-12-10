"""Freeze the planned 582-cell C8 matrix without executing any cell."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vpuft.final_campaign_matrix import DENSITIES, SEEDS_10, build_campaign_cells


INPUT_NAMES = (
    "attack_ground_truth.csv.gz", "generated_messages.csv.gz",
    "mobility_trace.csv.gz", "shared_detection_trace.jsonl.gz",
)


def canonical_hash(value) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def prepare(source: Path, verification: Path) -> tuple[dict, dict]:
    source_bytes = source.read_bytes()
    source_sha = hashlib.sha256(source_bytes).hexdigest()
    prior = json.loads(verification.read_text(encoding="utf-8"))
    if prior.get("status") != "verified" or prior.get("manifest_sha256") != source_sha:
        raise RuntimeError("Frozen trace manifest differs from the completed archive verification")
    records = json.loads(source_bytes)["traces"]
    trace_index = {}
    for row in records:
        key = (int(row["density"]), int(row["seed"]))
        if key in trace_index or "C8" not in row["layouts"]:
            raise RuntimeError(f"Duplicate or missing C8 trace: {key}")
        c8 = row["layouts"]["C8"]
        archived = {item["archive_name"]: item for item in c8["archived_files"]}
        if not set(INPUT_NAMES) <= set(archived):
            raise RuntimeError(f"C8 trace lacks raw input artifacts: {key}")
        input_hashes = {name: archived[name]["source_sha256"] for name in INPUT_NAMES}
        trace_index[key] = {"density": key[0], "seed": key[1], "layout": "C8",
                            "path": c8["path"], "input_source_sha256": input_hashes,
                            "trace_hash": canonical_hash(input_hashes)}
    expected_pairs = {(density, seed) for density in DENSITIES for seed in SEEDS_10}
    if set(trace_index) != expected_pairs:
        raise RuntimeError(f"C8 trace pair coverage differs: missing={sorted(expected_pairs - set(trace_index))}")
    cells = build_campaign_cells()
    for cell in cells:
        cell["trace_hash"] = trace_index[(cell["density"], cell["seed"])]["trace_hash"]
        cell["planned_key"] = canonical_hash(cell)
    trace_manifest = {"source_manifest": str(source.resolve()),
                      "source_manifest_sha256": source_sha,
                      "prior_verification": str(verification.resolve()),
                      "traces": [trace_index[key] for key in sorted(trace_index)]}
    campaign = {"campaign_id": "final-rsu8-hrw-ps-dataset-c-v1",
                "status": "planned_only", "layout": "C8", "expected_cells": 582,
                "stage_counts": dict(sorted(Counter(cell["stage"] for cell in cells).items())),
                "trace_manifest_sha256": canonical_hash(trace_manifest),
                "runtime_cell_ids_pending_code_and_effective_config_freeze": True,
                "cells": cells}
    return campaign, trace_manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--verification", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    campaign, traces = prepare(args.source, args.verification)
    args.output.mkdir(parents=True, exist_ok=True)
    outputs = ((args.output / "CAMPAIGN_SPEC.json", campaign),
               (args.output / "TRACE_MANIFEST.json", traces))
    for path, _ in outputs:
        if path.exists():
            raise FileExistsError(path)
    for path, value in outputs:
        path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"expected_cells": campaign["expected_cells"],
                      "stage_counts": campaign["stage_counts"],
                      "c8_traces": len(traces["traces"]), "status": "planned_only"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
