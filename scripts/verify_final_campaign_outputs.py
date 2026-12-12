"""Stream-verify every completed Dataset C cell without rerunning simulations."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CAMPAIGN = ROOT / "results" / "final_rsu8_hrw_campaign"
EXPECTED_STAGES = {
    "primary": 150, "fault": 48, "freshness": 48,
    "required_sources": 48, "pdr": 48, "margin": 96,
    "recovery_timeout": 64, "weights": 80,
}
OUTPUT = CAMPAIGN / "FINAL_CELL_VERIFICATION.json"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_one(row: dict, expected_commit: str, catalog: dict) -> int:
    if row["status"] != "completed_verified":
        raise ValueError(f"Unverified planned cell: {row['planned_key']}")
    if row["layout"] != "C8" or row["code_commit"] != expected_commit:
        raise ValueError(f"Layout or code commit mismatch: {row['planned_key']}")
    directory = Path(row["output_dir"]).resolve()
    if directory.parent != (CAMPAIGN / "cells").resolve() or directory.name != row["cell_id"]:
        raise ValueError(f"Cell output location mismatch: {row['planned_key']}")
    key = "|".join((row["architecture"], row["fault_profile"],
                    row["sensitivity_factor"] or "baseline", row["sensitivity_level"]))
    if catalog[key] != row["effective_config_hash"]:
        raise ValueError(f"Effective configuration hash mismatch: {row['planned_key']}")
    hashes = json.loads((directory / "OUTPUT_SHA256.json").read_text(encoding="utf-8"))
    expected_names = set(hashes) | {"OUTPUT_SHA256.json"}
    actual_names = {item.name for item in directory.iterdir() if item.is_file()}
    if actual_names != expected_names:
        raise ValueError(f"Missing or extra output files: {row['planned_key']}")
    size = 0
    for name, expected in hashes.items():
        path = directory / name
        if path.name != name or sha256_file(path) != expected:
            raise ValueError(f"Output SHA mismatch: {row['planned_key']} / {name}")
        size += path.stat().st_size
    context = json.loads((directory / "RUN_CONTEXT.json").read_text(encoding="utf-8"))
    identity = json.loads((directory / "CELL_IDENTITY.json").read_text(encoding="utf-8"))
    metrics = json.loads((directory / "metrics.json").read_text(encoding="utf-8"))
    if (identity["cell_id"] != row["cell_id"] or
            identity["campaign_id"] != "final-rsu8-hrw-ps-dataset-c-v1" or
            identity["trace_hash"] != row["trace_hash"] or
            identity["effective_config_hash"] != row["effective_config_hash"] or
            context["code_commit"] != expected_commit or
            context["trace_hash"] != row["trace_hash"] or
            context["campaign_cell"] is not True or
            context["layout"] != "C8" or
            context["architecture"] != row["architecture"] or
            int(context["density"]) != int(row["density"]) or
            int(context["seed"]) != int(row["seed"]) or
            int(metrics["case_count"]) < 1):
        raise ValueError(f"Cell context mismatch: {row['planned_key']}")
    return size


def verify(*, limit: int | None = None) -> dict:
    status = json.loads((CAMPAIGN / "RUN_STATUS.json").read_text(encoding="utf-8"))
    catalog = json.loads((CAMPAIGN / "EFFECTIVE_CONFIGS.json").read_text(encoding="utf-8"))[
        "cell_configurations"]
    with (CAMPAIGN / "RUN_MANIFEST.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    if len(rows) != 582 or len({row["planned_key"] for row in rows}) != 582:
        raise ValueError("Manifest does not contain 582 unique planned cells")
    if Counter(row["stage"] for row in rows) != EXPECTED_STAGES:
        raise ValueError("Stage counts differ from the approved 582-cell matrix")
    if (status["completed_verified_cells"] != 582 or status["failed_cells"] != 0 or
            status["pending_cells"] != 0):
        raise ValueError("RUN_STATUS does not certify 582 completed cells")
    selected = rows[:limit] if limit is not None else rows
    total_bytes = 0
    for index, row in enumerate(selected, 1):
        total_bytes += verify_one(row, status["current_commit"], catalog)
        if index % 50 == 0:
            print(f"verified {index}/{len(selected)} cells", flush=True)
    result = {
        "status": "PASS" if limit is None else "SAMPLE_PASS",
        "campaign_id": status["campaign_id"],
        "simulation_code_commit": status["current_commit"],
        "verified_cells": len(selected),
        "expected_cells": len(rows),
        "verified_stage_counts": dict(Counter(row["stage"] for row in selected)),
        "verified_output_bytes_excluding_sha_manifests": total_bytes,
        "run_manifest_sha256": sha256_file(CAMPAIGN / "RUN_MANIFEST.csv"),
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    if limit is None:
        OUTPUT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1:
        raise ValueError("--limit must be positive")
    print(json.dumps(verify(limit=args.limit), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
