"""Local resource-aware handoff for the already committed Dataset C runner.

This process waits for at least 3 GiB available RAM, then invokes the existing
one-worker runner. It never executes a cell itself or changes scientific data.
Only a failed *preflight* entry with no output may be returned to planned
status after the runner's retry cap; the repair is logged for audit.
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.final_baseline_pilot import available_memory_bytes  # noqa: E402

CAMPAIGN = ROOT / "results/final_rsu8_hrw_campaign"
STATUS = CAMPAIGN / "RUN_STATUS.json"
MANIFEST = CAMPAIGN / "RUN_MANIFEST.csv"
SUPERVISOR_STATUS = CAMPAIGN / "SUPERVISOR_STATUS.json"
SUPERVISOR_LOG = CAMPAIGN / "SUPERVISOR_LOG.jsonl"
LOCK = CAMPAIGN / "SUPERVISOR.lock"
PREFERRED_RAM = 3 * 1024**3
MIN_FREE_DISK = 20_000_000_000
RESOURCE_ERROR = "2 GiB RAM or 20 GB disk reserve gate failed"


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def atomic_json(path: Path, value: dict) -> None:
    stage = path.with_suffix(path.suffix + ".tmp")
    stage.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    os.replace(stage, path)


def log(kind: str, **detail) -> None:
    with SUPERVISOR_LOG.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"time_utc": now(), "kind": kind, **detail},
                                sort_keys=True) + "\n")


def repair_resource_preflight_only() -> int:
    """Clear exhausted retry metadata only when no cell execution began."""
    with MANIFEST.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        fieldnames = reader.fieldnames
        rows = list(reader)
    repaired = 0
    for row in rows:
        if row["status"] != "failed" or row["last_error"] != RESOURCE_ERROR:
            continue
        if row.get("output_dir"):
            raise RuntimeError("Refusing to repair preflight row with an output directory")
        if row.get("cell_id"):
            raise RuntimeError("Refusing to repair preflight row with a cell ID")
        log("resource_preflight_retry_reopened", planned_key=row["planned_key"],
            prior_retry_count=row.get("retry_count"))
        row["status"] = "planned_only"
        row["retry_count"] = "0"
        row["last_error"] = ""
        repaired += 1
    if repaired:
        staged = MANIFEST.with_suffix(".csv.supervisor.tmp")
        with staged.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
        os.replace(staged, MANIFEST)
    return repaired


def main() -> int:
    CAMPAIGN.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise RuntimeError("A campaign supervisor lock already exists")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps({"pid": os.getpid(), "started_at_utc": now()}))
    try:
        while True:
            campaign_status = json.loads(STATUS.read_text(encoding="utf-8"))
            completed = int(campaign_status["completed_verified_cells"])
            if completed >= 582:
                atomic_json(SUPERVISOR_STATUS, {
                    "state": "campaign_cells_complete", "completed": completed,
                    "updated_at_utc": now(), "pid": os.getpid()})
                log("campaign_cells_complete", completed=completed)
                return 0
            ram = available_memory_bytes()
            disk = shutil.disk_usage(CAMPAIGN).free
            if ram < PREFERRED_RAM or disk < MIN_FREE_DISK:
                atomic_json(SUPERVISOR_STATUS, {
                    "state": "waiting_for_resources", "completed": completed,
                    "available_ram_bytes": ram, "preferred_ram_bytes": PREFERRED_RAM,
                    "free_disk_bytes": disk, "required_disk_bytes": MIN_FREE_DISK,
                    "updated_at_utc": now(), "pid": os.getpid()})
                time.sleep(30)
                continue
            if (CAMPAIGN / "CAMPAIGN.lock").exists():
                atomic_json(SUPERVISOR_STATUS, {
                    "state": "waiting_for_existing_runner", "completed": completed,
                    "updated_at_utc": now(), "pid": os.getpid()})
                time.sleep(30)
                continue
            repair_resource_preflight_only()
            atomic_json(SUPERVISOR_STATUS, {
                "state": "running", "completed": completed,
                "available_ram_bytes": ram, "free_disk_bytes": disk,
                "updated_at_utc": now(), "pid": os.getpid()})
            log("runner_started", completed=completed, ram=ram, disk=disk)
            with (CAMPAIGN / "SUPERVISOR_RUNNER_OUTPUT.log").open("a", encoding="utf-8") as output:
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/run_final_campaign.py"), "resume"],
                    cwd=ROOT, stdout=output, stderr=subprocess.STDOUT,
                    check=False,
                )
            after = json.loads(STATUS.read_text(encoding="utf-8"))
            log("runner_exited", exit_code=result.returncode,
                completed=after["completed_verified_cells"],
                blocker=after.get("active_blocker"))
            if result.returncode == 0:
                continue
            if after.get("active_blocker") == RESOURCE_ERROR:
                time.sleep(30)
                continue
            atomic_json(SUPERVISOR_STATUS, {
                "state": "blocked_nonresource_error",
                "completed": after["completed_verified_cells"],
                "blocker": after.get("active_blocker"),
                "updated_at_utc": now(), "pid": os.getpid()})
            return result.returncode
    finally:
        try:
            if json.loads(LOCK.read_text(encoding="utf-8"))["pid"] == os.getpid():
                LOCK.unlink()
        except (OSError, ValueError, KeyError):
            pass


if __name__ == "__main__":
    raise SystemExit(main())
