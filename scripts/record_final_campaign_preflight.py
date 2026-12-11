"""Record an honest, lightweight resource and progress snapshot before cell execution."""

from __future__ import annotations

import json
import hashlib
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.final_baseline_pilot import MIN_FREE_DISK, MIN_RAM, available_memory_bytes  # noqa: E402

CAMPAIGN = ROOT / "results/final_rsu8_hrw_campaign"
BASELINE_PILOTS = (("A1", 20, 710001), ("A0", 20, 710001),
                   ("A1", 100, 710001), ("A0", 100, 710001))


def next_baseline_pilot(pilots_dir: Path) -> tuple[str, int, int] | None:
    """Return the first pilot without a recorded passing reference comparison."""
    for architecture, density, seed in BASELINE_PILOTS:
        pilot = pilots_dir / f"baseline_{architecture}_d{density}_s{seed}"
        comparison = pilot / "REFERENCE_COMPARISON.json"
        if not comparison.exists():
            return architecture, density, seed
        if json.loads(comparison.read_text(encoding="utf-8")).get("status") != "PASS":
            return architecture, density, seed
        hashes_path = pilot / "OUTPUT_SHA256.json"
        if not hashes_path.exists():
            return architecture, density, seed
        hashes = json.loads(hashes_path.read_text(encoding="utf-8"))
        if not hashes or any(not (pilot / name).is_file() or
                             hashlib.sha256((pilot / name).read_bytes()).hexdigest() != expected
                             for name, expected in hashes.items()):
            return architecture, density, seed
    return None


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
    next_pilot = next_baseline_pilot(CAMPAIGN / "pilots")
    if next_pilot is None:
        resume = f"& '{python}' scripts/record_final_campaign_preflight.py"
    else:
        architecture, density, seed = next_pilot
        basename = f"baseline_{architecture}_d{density}_s{seed}"
        resume = (
            f"& '{python}' scripts/final_baseline_pilot.py "
            "--trace-manifest results/final_rsu8_hrw_campaign/TRACE_MANIFEST.json "
            f"--density {density} --seed {seed} --architecture {architecture} "
            f"--output results/final_rsu8_hrw_campaign/pilots/{basename}"
        )
    status = {
        "campaign_id": spec["campaign_id"],
        "current_commit": commit,
        "current_phase": ("Phase 3 baseline equivalence pending" if next_pilot
                          else "Phase 4 HRW-PS integration"),
        "current_environment_identifier": resource["environment_identifier"],
        "active_runner_identity": None,
        "active_cell": None,
        "expected_cells": spec["expected_cells"],
        "completed_verified_cells": 0,
        "failed_cells": 0,
        "pending_cells": spec["expected_cells"],
        "baseline_pilots_passed": (BASELINE_PILOTS.index(next_pilot)
                                   if next_pilot is not None else len(BASELINE_PILOTS)),
        "baseline_next_pilot": ({"architecture": next_pilot[0], "density": next_pilot[1],
                                 "seed": next_pilot[2]} if next_pilot else None),
        "status_by_sensitivity_factor": {
            name: {"planned": count, "completed_verified": 0}
            for name, count in spec["stage_counts"].items()
        },
        "last_progress_timestamp_utc": now,
        "resource_state": resource,
        "active_blocker": blocker if next_pilot else None,
        "retry_count": 0,
        "exact_safe_resume_command": resume,
        "durable_output_location": str(CAMPAIGN),
        "next_required_action": ("Run and compare the next baseline pilot after the resource gate passes"
                                 if next_pilot else "Freeze clean RSU8 baseline and integrate HRW-PS"),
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
