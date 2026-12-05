"""Run exactly one frozen C8 V5 primary cell for bounded resource planning."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from scripts.run_rsu8_rebaseline import (
    _trace_archive_ok, atomic_json, effective_variants, execute_architecture_cell, save_rows, sha,
)
from scripts.run_rsu8_v5_rebaseline import (
    MAX_CELL_SECONDS, PRIMARY_PROFILE, VALIDATORS, build_v5_baseline,
    reconcile_cell_timing, run_with_timeout,
)


def save_benchmark_tables(output: Path, tables: dict[str, list[dict]]) -> int:
    directory = output.with_suffix("")
    if directory.exists():
        raise FileExistsError(f"Refusing to overwrite bounded benchmark tables: {directory}")
    for name, rows in tables.items():
        save_rows(directory / f"{name}.csv", rows)
    return sum(path.stat().st_size for path in directory.glob("*.csv"))


def benchmark(manifest_path: Path, output: Path, *, density: int, seed: int,
              architecture: str = "Distributed", variant_id: str = "baseline") -> dict:
    if output.exists() or output.with_suffix("").exists():
        raise FileExistsError(f"Refusing to overwrite bounded benchmark: {output}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    matching = [row for row in manifest["traces"]
                if int(row["density"]) == density and int(row["seed"]) == seed]
    if len(matching) != 1 or not _trace_archive_ok(matching[0]["layouts"]["C8"]):
        raise RuntimeError("Selected frozen C8 archive failed verification")
    base = build_v5_baseline(profile=PRIMARY_PROFILE)
    variants = effective_variants(base)
    if variant_id not in variants:
        raise ValueError(f"Unknown bounded V5 variant: {variant_id}")
    started_mono, started_perf = time.monotonic_ns(), time.perf_counter_ns()
    values, usage = run_with_timeout(
        execute_architecture_cell,
        kwargs=dict(base=base, config=variants[variant_id]["config"],
                    variant_id=variant_id, density=density,
                    seed=seed, layout="C8", architecture_name=architecture,
                    trace_record=matching[0], expected_validators=VALIDATORS,
                    expected_rsu_count=8),
        timeout_seconds=MAX_CELL_SECONDS, include_resource_usage=True,
    )
    metric, decisions, opportunity, availability, common, cell_manifest, evidence = values
    reconcile_cell_timing(metric, cell_manifest,
                          monotonic_seconds=(time.monotonic_ns() - started_mono) / 1e9,
                          perf_counter_seconds=(time.perf_counter_ns() - started_perf) / 1e9)
    metric.update(usage)
    cell = {"variant_id": variant_id, "density": density, "seed": seed,
            "layout": "C8", "architecture": architecture}
    table_bytes = save_benchmark_tables(output, {
        "METRICS_BY_SEED": [metric], "CASE_DECISIONS": decisions,
        "FIXED_OPPORTUNITIES": [opportunity], "DECISION_AVAILABILITY": availability,
        "COMMON_CASE_UNIVERSE": common,
        "CASE_EVIDENCE_DIVERSITY": [{**cell, **row} for row in evidence],
        "RUN_MANIFEST": [cell_manifest],
    })
    record = {"status": "completed", "profile": PRIMARY_PROFILE,
              "archive_manifest_sha256": sha(manifest_path), "density": density, "seed": seed,
              "layout": "C8", "architecture": architecture, "variant_id": variant_id,
              "metric": metric,
              "opportunity": opportunity, "cell_manifest": cell_manifest,
              "table_output_bytes": table_bytes,
              "decision_rows": len(decisions), "availability_rows": len(availability),
              "common_case_rows": len(common), "evidence_rows": len(evidence)}
    atomic_json(output, record)
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive-manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--density", required=True, type=int)
    parser.add_argument("--seed", required=True, type=int)
    parser.add_argument("--architecture", choices=("C100", "Distributed"), default="Distributed")
    parser.add_argument("--variant", default="baseline")
    args = parser.parse_args()
    record = benchmark(args.archive_manifest, args.output, density=args.density, seed=args.seed,
                       architecture=args.architecture, variant_id=args.variant)
    print(json.dumps({key: record[key] for key in (
        "status", "density", "seed", "architecture", "variant_id", "decision_rows")}, indent=2))


if __name__ == "__main__":
    main()
