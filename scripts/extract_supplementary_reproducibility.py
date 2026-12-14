"""Extract verified coordinator load and communication counts from saved cells only.

This script never invokes the simulator or writes into either campaign directory.
"""
from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FINAL = ROOT / "results" / "final_hrw_ps_closure_v1"
OUT = ROOT / "docs" / "final_research" / "supplementary_reproducibility"
VALIDATORS = tuple(f"rsu-{i}" for i in range(1, 6))
DENSITIES = (20, 40, 60, 80, 100)
SEEDS = tuple(range(710001, 710011))
ARCHITECTURES = ("A0", "A1", "A2")


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(name: str, fields: list[str], rows: list[dict]) -> None:
    with (OUT / name).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def is_primary(row: dict[str, str]) -> bool:
    return (row["stage"] == "primary" and row["layout"] == "C8"
            and row["fault_profile"] == "normal"
            and row["sensitivity_factor"] == ""
            and row["sensitivity_level"] == "baseline")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    manifest_path = FINAL / "RUN_MANIFEST_COMPOSITE.csv"
    metrics_path = FINAL / "FINAL_METRICS_BY_SEED.csv"
    communication_path = FINAL / "FINAL_COMMUNICATION_BREAKDOWN.csv"
    provenance = json.loads((FINAL / "FINAL_PROVENANCE_MANIFEST.json").read_text(encoding="utf-8"))
    assert provenance["artifacts"]["RUN_MANIFEST_COMPOSITE.csv"] == sha(manifest_path)
    assert provenance["artifacts"]["FINAL_METRICS_BY_SEED.csv"] == sha(metrics_path)
    assert provenance["artifacts"]["FINAL_COMMUNICATION_BREAKDOWN.csv"] == sha(communication_path)

    primary = [r for r in read_csv(manifest_path) if is_primary(r)]
    assert len(primary) == 150
    by_key = {(r["architecture"], int(r["density"]), int(r["seed"])): r for r in primary}
    assert len(by_key) == 150
    assert set(by_key) == {(a, d, s) for a in ARCHITECTURES for d in DENSITIES for s in SEEDS}
    metrics = {r["cell_id"]: r for r in read_csv(metrics_path)}
    assert all(r["cell_id"] in metrics for r in primary)

    cell_rows = []
    totals: dict[str, Counter[str]] = defaultdict(Counter)
    verified_source_files = 0
    for architecture in ("A1", "A2"):
        for density in DENSITIES:
            for seed in SEEDS:
                row = by_key[(architecture, density, seed)]
                other = by_key[("A1" if architecture == "A2" else "A2", density, seed)]
                assert row["status"] == "completed_verified"
                assert row["trace_hash"] == other["trace_hash"]
                assert row["cell_id"] == metrics[row["cell_id"]]["cell_id"]
                assert row["output_manifest_sha256"] == metrics[row["cell_id"]]["output_manifest_sha256"]
                assert row["source_commit"] == metrics[row["cell_id"]]["source_commit"]
                case_count = int(metrics[row["cell_id"]]["case_count"])
                assert case_count == int(metrics[other["cell_id"]]["case_count"])
                cell_dir = Path(row["output_dir"]).resolve()
                expected_parent = (ROOT / "results" /
                                   ("final_rsu8_hrw_campaign" if architecture == "A1"
                                    else "final_hrw_ps_closure_v1") / "cells").resolve()
                assert cell_dir.parent == expected_parent and cell_dir.name == row["cell_id"]
                source = cell_dir / "extension_metrics.json"
                output_manifest = cell_dir / "OUTPUT_SHA256.json"
                assert sha(output_manifest) == row["output_manifest_sha256"]
                listed = json.loads(output_manifest.read_text(encoding="utf-8"))
                assert set(listed) == {p.name for p in cell_dir.iterdir() if p.is_file()
                                       and p.name != "OUTPUT_SHA256.json"}
                for filename, digest in listed.items():
                    assert sha(cell_dir / filename) == digest, (row["cell_id"], filename)
                    verified_source_files += 1
                source_hash = sha(source)
                assert source_hash == listed["extension_metrics.json"]
                identity = json.loads((cell_dir / "CELL_IDENTITY.json").read_text(encoding="utf-8"))
                context = json.loads((cell_dir / "RUN_CONTEXT.json").read_text(encoding="utf-8"))
                assert identity["cell_id"] == row["cell_id"]
                assert identity["trace_hash"] == row["trace_hash"]
                assert context["architecture"] == architecture and context["layout"] == "C8"
                assert context["density"] == density and context["seed"] == seed
                assert context["stage"] == "primary"
                counts = json.loads(source.read_text(encoding="utf-8"))["coordinator_counts"]
                assert set(counts) == set(VALIDATORS)
                assert all(isinstance(counts[v], int) and counts[v] >= 0 for v in VALIDATORS)
                assert sum(counts.values()) == case_count
                totals[architecture].update(counts)
                cell_rows.append({
                    "architecture": architecture, "density": density, "seed": seed,
                    "cell_id": row["cell_id"], "trace_hash": row["trace_hash"],
                    "source_commit": row["source_commit"], "case_count": case_count,
                    **{v: counts[v] for v in VALIDATORS},
                    "source_path": source.relative_to(ROOT).as_posix(),
                    "source_sha256": source_hash,
                    "output_manifest_sha256": row["output_manifest_sha256"],
                })
    assert len(cell_rows) == 100
    assert sum(totals["A1"].values()) == sum(totals["A2"].values()) == 17569
    assert [totals["A1"][v] for v in VALIDATORS] == [2859, 3175, 4129, 2964, 4442]
    write_csv("COORDINATOR_COUNTS_BY_CELL.csv",
              ["architecture", "density", "seed", "cell_id", "trace_hash", "source_commit",
               "case_count", *VALIDATORS, "source_path", "source_sha256",
               "output_manifest_sha256"], cell_rows)

    load_rows = []
    statistics = {}
    for architecture in ("A1", "A2"):
        counts = totals[architecture]
        count_sum = sum(counts.values())
        jain = count_sum ** 2 / (len(VALIDATORS) * sum(counts[v] ** 2 for v in VALIDATORS))
        gap = (max(counts.values()) - min(counts.values())) / count_sum * 100
        statistics[architecture] = {"total": count_sum, "jain": jain,
                                    "load_share_gap_percentage_points": gap}
        for validator in VALIDATORS:
            load_rows.append({"architecture": architecture, "validator": validator,
                              "cases": counts[validator], "total_cases": count_sum,
                              "share_percent": f"{100 * counts[validator] / count_sum:.12f}",
                              "jain": f"{jain:.12f}",
                              "load_share_gap_percentage_points": f"{gap:.12f}"})
    statistics["relative_gap_reduction_percent"] = (
        1 - statistics["A2"]["load_share_gap_percentage_points"] /
        statistics["A1"]["load_share_gap_percentage_points"]) * 100
    write_csv("COORDINATOR_LOAD_COMPARISON.csv",
              ["architecture", "validator", "cases", "total_cases", "share_percent",
               "jain", "load_share_gap_percentage_points"], load_rows)

    message_counts: dict[str, Counter[str]] = defaultdict(Counter)
    per_cell = Counter()
    eligible = {r["cell_id"] for r in primary}
    for row in read_csv(communication_path):
        if row["cell_id"] not in eligible:
            continue
        assert row["stage"] == "primary" and row["fault_profile"] == "normal"
        assert row["sensitivity_factor"] == "" and row["sensitivity_level"] == "baseline"
        architecture = row["architecture"]
        assert architecture in ARCHITECTURES
        attempts = int(row["attempts"])
        assert attempts >= 0
        message_counts[row["message_type"]][architecture] += attempts
        per_cell[row["cell_id"]] += attempts
    assert all(per_cell[r["cell_id"]] == int(metrics[r["cell_id"]]["messages_total"])
               for r in primary)
    communication_rows = []
    for message_type in sorted(message_counts):
        values = message_counts[message_type]
        communication_rows.append({"message_type": message_type,
                                   **{a: values[a] for a in ARCHITECTURES},
                                   "A2_minus_A1": values["A2"] - values["A1"]})
    total = {a: sum(message_counts[t][a] for t in message_counts) for a in ARCHITECTURES}
    assert total == {"A0": 685579, "A1": 509567, "A2": 685586}
    assert total["A2"] - total["A1"] == 176019
    communication_rows.append({"message_type": "TOTAL", **total,
                               "A2_minus_A1": total["A2"] - total["A1"]})
    write_csv("COMMUNICATION_ATTEMPTS_RECONCILIATION.csv",
              ["message_type", *ARCHITECTURES, "A2_minus_A1"], communication_rows)

    audit = {"status": "PASS", "source_commit": "f78fc77cbd91bfe74f5f6d1aaa7567523af588f5",
             "scope": "primary normal C8; densities 20-100; seeds 710001-710010",
             "cell_counts": {"A0": 50, "A1": 50, "A2": 50},
             "verified_source_files": verified_source_files,
             "source_sha256": {
                 "RUN_MANIFEST_COMPOSITE.csv": sha(manifest_path),
                 "FINAL_METRICS_BY_SEED.csv": sha(metrics_path),
                 "FINAL_COMMUNICATION_BREAKDOWN.csv": sha(communication_path),
             },
             "load_statistics": statistics, "message_attempt_totals": total,
             "message_attempt_difference_A2_minus_A1": total["A2"] - total["A1"],
             "outputs_sha256": {name: sha(OUT / name) for name in (
                 "COORDINATOR_COUNTS_BY_CELL.csv", "COORDINATOR_LOAD_COMPARISON.csv",
                 "COMMUNICATION_ATTEMPTS_RECONCILIATION.csv")}}
    (OUT / "SUPPLEMENTARY_EXTRACTION_AUDIT.json").write_text(
        json.dumps(audit, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": audit["status"], "cells": len(cell_rows),
                      "verified_source_files": verified_source_files,
                      "load_statistics": statistics, "message_attempt_totals": total}, sort_keys=True))


if __name__ == "__main__":
    main()
