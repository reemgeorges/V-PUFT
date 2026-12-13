"""Assemble 324 verified historical controls and 258 verified final A2 cells."""
from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OLD = ROOT / "results" / "final_rsu8_hrw_campaign"
NEW = ROOT / "results" / "final_hrw_ps_closure_v1"
OLD_COMMIT = "96e874db0b5f0d9e091d8e22e54541ed7cda8e20"
NEW_COMMIT = "fb3f752f87c3876143665126cece7097cc4a649c"
EXPECTED = {"primary": 150, "fault": 48, "freshness": 48,
            "required_sources": 48, "pdr": 48, "margin": 96,
            "recovery_timeout": 64, "weights": 80}


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def write_json(path: Path, value: dict) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2,
                                    sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def main() -> None:
    historical = json.loads((OLD / "FINAL_CELL_VERIFICATION.json").read_text(encoding="utf-8"))
    if historical.get("status") != "PASS" or historical.get("verified_cells") != 582:
        raise ValueError("Historical Dataset C verification is absent")
    if sha(OLD / "RUN_MANIFEST.csv") != historical["run_manifest_sha256"]:
        raise ValueError("Historical Dataset C manifest changed after verification")
    new_status = json.loads((NEW / "RUN_STATUS.json").read_text(encoding="utf-8"))
    if (new_status.get("completed_verified_cells") != 258 or
            new_status.get("pending_cells") != 0 or (NEW / "CAMPAIGN.lock").exists()):
        raise ValueError("Final A2 campaign is incomplete or still active")
    old_rows = read_csv(OLD / "RUN_MANIFEST.csv")
    new_rows = read_csv(NEW / "RUN_MANIFEST.csv")
    if len(old_rows) != 582 or len(new_rows) != 258:
        raise ValueError("Source manifest sizes are incorrect")
    if Counter(r["architecture"] for r in old_rows) != {"A0": 170, "A1": 154, "A2": 258}:
        raise ValueError("Historical architecture counts are incorrect")
    if Counter(r["architecture"] for r in new_rows) != {"A2": 258}:
        raise ValueError("New campaign contains a reference architecture")
    original_a2 = {r["cell_id"]: r for r in old_rows if r["architecture"] == "A2"}
    seen_references = set()
    combined = []
    for row in old_rows:
        if row["architecture"] == "A2":
            continue
        if row["status"] != "completed_verified" or row["code_commit"] != OLD_COMMIT:
            raise ValueError("Invalid historical reference cell")
        combined.append({**row, "source_campaign": "original_dataset_c_v1",
                         "source_commit": OLD_COMMIT,
                         "output_manifest_sha256": sha(Path(row["output_dir"]) / "OUTPUT_SHA256.json"),
                         "reference_cell_id": row["cell_id"]})
    for row in new_rows:
        if row["status"] != "completed_verified" or row["code_commit"] != NEW_COMMIT:
            raise ValueError("Invalid final A2 cell")
        reference_id = row["reference_cell_id"]
        if reference_id in seen_references or reference_id not in original_a2:
            raise ValueError("Missing or duplicated original A2 reference")
        seen_references.add(reference_id)
        old = original_a2[reference_id]
        for key in ("stage", "architecture", "layout", "density", "seed", "fault_profile",
                    "sensitivity_factor", "sensitivity_level", "trace_hash",
                    "effective_config_hash"):
            if row[key] != old[key]:
                raise ValueError(f"Scientific input mismatch: {reference_id} / {key}")
        combined.append({**row, "source_campaign": "corrected_hrw_ps_closure_v1",
                         "source_commit": NEW_COMMIT,
                         "output_manifest_sha256": sha(Path(row["output_dir"]) / "OUTPUT_SHA256.json")})
    if len(seen_references) != 258 or len(combined) != 582:
        raise ValueError("Final result positions are incomplete")
    if Counter(r["stage"] for r in combined) != EXPECTED:
        raise ValueError("Approved stage matrix changed")
    if len({r["cell_id"] for r in combined}) != 582:
        raise ValueError("Duplicate final cell identity")
    if any(r["layout"] != "C8" for r in combined):
        raise ValueError("Non-C8 cell in final matrix")
    combined.sort(key=lambda r: (r["stage"], int(r["density"]), int(r["seed"]),
                                 r["architecture"], r["fault_profile"], r["sensitivity_level"]))
    path = NEW / "RUN_MANIFEST_COMPOSITE.csv"
    columns = list(dict.fromkeys(key for row in combined for key in row))
    temporary = path.with_suffix(".csv.tmp")
    with temporary.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(combined)
    temporary.replace(path)
    verification = {
        "status": "PASS", "campaign_id": "final-hrw-ps-composite-v1",
        "verified_cells": 582, "source_counts": {"A0_original": 170, "A1_original": 154,
                                                   "A2_corrected_final": 258},
        "verified_stage_counts": EXPECTED,
        "run_manifest_sha256": sha(path),
        "historical_manifest_sha256": sha(OLD / "RUN_MANIFEST.csv"),
        "historical_verification_sha256": sha(OLD / "FINAL_CELL_VERIFICATION.json"),
        "new_manifest_sha256": sha(NEW / "RUN_MANIFEST.csv"),
        "pilot_gate_sha256": sha(NEW / "PILOT_GATE.json"),
        "instrumentation_control_sha256": sha(NEW / "INSTRUMENTATION_CONTROL.json"),
        "diagnostic_manifest_sha256": sha(ROOT / "results" / "hrw_ps_recovery_diagnostic_v2" / "RUN_MANIFEST.csv"),
        "source_output_manifests_verified": True,
        "source_sha256_scope": "Historical 582-cell verification reused; final 258-cell output hashes independently checked by final runner verify before assembly",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    write_json(NEW / "FINAL_CELL_VERIFICATION.json", verification)
    trace = json.loads((OLD / "TRACE_MANIFEST.json").read_text(encoding="utf-8"))
    write_json(NEW / "TRACE_MANIFEST.json", trace)
    print(json.dumps({"status": "PASS", "cells": len(combined),
                      "stage_counts": EXPECTED, "manifest_sha256": verification["run_manifest_sha256"]}))


if __name__ == "__main__":
    main()
