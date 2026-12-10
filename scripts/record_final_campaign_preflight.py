"""Record an honest, lightweight resource and progress snapshot before cell execution."""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from final_baseline_pilot import MIN_FREE_DISK, MIN_RAM, available_memory_bytes

ROOT = Path(__file__).resolve().parents[1]
CAMPAIGN = ROOT / "results/final_rsu8_hrw_campaign"


def write_atomic(path: Path, value: dict) -> None:
    staging = path.with_suffix(path.suffix + ".tmp")
    staging.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    staging.replace(path)


def main() -> int:
    spec = json.loads((CAMPAIGN / "CAMPAIGN_SPEC.json").read_text(encoding="utf-8"))
    existing = CAMPAIGN / "RUN_STATUS.json"
    if existing.exists() and json.loads(existing.read_text(encoding="utf-8")).get("completed_verified_cells", 0):
        raise RuntimeError("Refusing to replace a status file with completed cells")
    now = datetime.now(timezone.utc).isoformat()
    ram = available_memory_bytes()
    disk = shutil.disk_usage(CAMPAIGN).free
    commit = subprocess.check_output(
        ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-C", str(ROOT), "rev-parse", "HEAD"],
        text=True,
    ).strip()
    resource = {
        "measured_at_utc": now,
        "environment_identifier": f"local-{platform.system().lower()}",
        "available_ram_bytes": ram,
        "free_disk_bytes": disk,
        "required_ram_bytes": MIN_RAM,
        "required_free_disk_bytes": MIN_FREE_DISK,
        "cell_resource_gate_passed": ram >= MIN_RAM and disk >= MIN_FREE_DISK,
        "measurement_scope": "host available RAM and campaign-volume free disk; no cell launched",
    }
    blocker = None if resource["cell_resource_gate_passed"] else (
        "RAM below 2 GiB baseline-pilot gate" if ram < MIN_RAM else "Disk below 20 GB reserve"
    )
    python = Path(sys.executable).resolve()
    resume = (
        f"& '{python}' scripts/final_baseline_pilot.py "
        "--trace-manifest results/final_rsu8_hrw_campaign/TRACE_MANIFEST.json "
        "--density 20 --seed 710001 --architecture A1 "
        "--output results/final_rsu8_hrw_campaign/pilots/baseline_A1_d20_s710001"
    )
    status = {
        "campaign_id": spec["campaign_id"],
        "current_commit": commit,
        "current_phase": "Phase 3 baseline equivalence pending",
        "current_environment_identifier": resource["environment_identifier"],
        "active_runner_identity": None,
        "active_cell": None,
        "expected_cells": spec["expected_cells"],
        "completed_verified_cells": 0,
        "failed_cells": 0,
        "pending_cells": spec["expected_cells"],
        "status_by_sensitivity_factor": {
            name: {"planned": count, "completed_verified": 0}
            for name, count in spec["stage_counts"].items()
        },
        "last_progress_timestamp_utc": now,
        "resource_state": resource,
        "active_blocker": blocker or "Baseline equivalence gate has not passed",
        "retry_count": 0,
        "exact_safe_resume_command": resume,
        "durable_output_location": str(CAMPAIGN),
        "next_required_action": "Run A0/A1 matched baseline pilots when the resource gate passes; compare before HRW integration",
        "scientific_results_present": False,
    }
    write_atomic(CAMPAIGN / "RESOURCE_PROFILE.json", resource)
    write_atomic(existing, status)
    print(json.dumps({"cell_resource_gate_passed": resource["cell_resource_gate_passed"],
                      "available_ram_bytes": ram, "free_disk_bytes": disk,
                      "active_blocker": status["active_blocker"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
