"""Create compact planned-only Dataset C records without launching cells."""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
from dataclasses import asdict, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vpuft.final_rsu8 import build_primary_original_evidence_config  # noqa: E402

CAMPAIGN = ROOT / "results/final_rsu8_hrw_campaign"
FIELDS = ("planned_key", "stage", "architecture", "layout", "density", "seed",
          "fault_profile", "sensitivity_factor", "sensitivity_level", "trace_hash", "status")


def canonical_sha(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=False).encode("utf-8")).hexdigest()


def write_new(path: Path, content: str) -> None:
    if path.exists():
        raise FileExistsError(f"Preserving existing campaign record: {path}")
    path.write_text(content, encoding="utf-8", newline="")


def main() -> int:
    spec = json.loads((CAMPAIGN / "CAMPAIGN_SPEC.json").read_text(encoding="utf-8"))
    cells = spec["cells"]
    if len(cells) != 582 or len({cell["planned_key"] for cell in cells}) != 582:
        raise ValueError("Expected exactly 582 unique planned cells")
    for name in ("RUN_MANIFEST.csv", "RUN_CONTEXT.json", "EFFECTIVE_CONFIGS.json", "ERROR_LOG.jsonl"):
        if (CAMPAIGN / name).exists():
            raise FileExistsError(f"Preserving existing {name}")
    base = build_primary_original_evidence_config()
    central = replace(base, network=replace(base.network, central_backhaul_extra_latency_ms=100.0))
    configs = {
        "status": "partial_baseline_only",
        "A0": {"config_sha256": canonical_sha(asdict(central)),
               "base": "frozen_dataset_b_effective_config", "backhaul_ms": 100.0},
        "A1": {"config_sha256": canonical_sha(asdict(base)),
               "base": "frozen_dataset_b_effective_config", "coordinator_strategy": "first_observer_then_hash"},
        "A2": {"status": "pending_hrw_integration_and_timeout_freeze"},
        "sensitivity_effective_configs": "pending_runtime_commit_and_timeout_freeze",
    }
    commit = subprocess.check_output(
        ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-C", str(ROOT), "rev-parse", "HEAD"],
        text=True,
    ).strip()
    context = {
        "campaign_id": spec["campaign_id"], "status": "planned_only",
        "prepared_from_commit": commit, "expected_cells": 582,
        "completed_verified_cells": 0, "layout": "C8",
        "trace_manifest_sha256": spec["trace_manifest_sha256"],
        "runtime_cell_ids_pending_code_and_effective_config_freeze": True,
        "no_experiment_executed_by_bootstrap": True,
    }
    with (CAMPAIGN / "RUN_MANIFEST.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        for cell in cells:
            writer.writerow({**{key: cell.get(key, "") for key in FIELDS}, "status": "planned_only"})
    write_new(CAMPAIGN / "RUN_CONTEXT.json", json.dumps(context, indent=2, sort_keys=True) + "\n")
    write_new(CAMPAIGN / "EFFECTIVE_CONFIGS.json", json.dumps(configs, indent=2, sort_keys=True) + "\n")
    write_new(CAMPAIGN / "ERROR_LOG.jsonl", "")
    print(json.dumps({"planned_cells": len(cells), "completed_verified_cells": 0,
                      "A2_status": configs["A2"]["status"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
