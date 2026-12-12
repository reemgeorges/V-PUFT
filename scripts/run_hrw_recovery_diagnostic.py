"""Run only the approved 16-cell, versioned HRW-PS recovery diagnostic.

Commands: initialize, validate, status, run, resume, verify. One child worker,
the original 2 GiB RAM and 20 GB disk gates, and SHA-256 checkpoints per cell.
This module never writes to the frozen Dataset C campaign directory.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from scripts import run_final_campaign as base  # noqa: E402

FROZEN = ROOT / "results" / "final_rsu8_hrw_campaign"
DIAG = ROOT / "results" / "hrw_ps_recovery_diagnostic_v2"
MANIFEST = DIAG / "RUN_MANIFEST.csv"
STATUS = DIAG / "RUN_STATUS.json"
LOCK = DIAG / "DIAGNOSTIC.lock"
SPEC = DIAG / "DIAGNOSTIC_SPEC.json"
FIELDS = (*base.FIELDNAMES, "reference_cell_id")
ARCHITECTURES = ("A1", "A2")
DENSITIES = (20, 100)
SEED = 710001
PROFILES = ("normal", "coordinator_crash", "ack_then_stall", "transient_delay")


def _configure_base() -> None:
    base.CAMPAIGN = DIAG
    base.CELLS = DIAG / "cells"
    base.MANIFEST = MANIFEST
    base.STATUS = STATUS
    base.ERROR_LOG = DIAG / "ERROR_LOG.jsonl"
    base.LOCK = LOCK
    base.TRACE_MANIFEST = FROZEN / "TRACE_MANIFEST.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _commit() -> str:
    return subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                                   text=True).strip()


def _planned() -> list[dict]:
    with (FROZEN / "RUN_MANIFEST.csv").open(newline="", encoding="utf-8") as handle:
        frozen = list(csv.DictReader(handle))
    output = []
    for architecture in ARCHITECTURES:
        for density in DENSITIES:
            for profile in PROFILES:
                stage = "primary" if profile == "normal" else "fault"
                reference = next(row for row in frozen if
                                 row["stage"] == stage and
                                 row["architecture"] == architecture and
                                 int(row["density"]) == density and
                                 int(row["seed"]) == SEED and
                                 row["fault_profile"] == profile)
                if reference["status"] != "completed_verified":
                    raise RuntimeError("Frozen reference is not verified")
                cell = {"stage": "diagnostic", "architecture": architecture,
                        "layout": "C8", "density": density, "seed": SEED,
                        "fault_profile": profile, "sensitivity_factor": "",
                        "sensitivity_level": "baseline",
                        "trace_hash": reference["trace_hash"],
                        "reference_cell_id": reference["cell_id"]}
                cell["planned_key"] = hashlib.sha256(base._canonical(cell)).hexdigest()
                if base._effective_hash(cell) != reference["effective_config_hash"]:
                    raise RuntimeError("Diagnostic scientific config differs from frozen reference")
                output.append(cell)
    if len(output) != 16 or len({x["planned_key"] for x in output}) != 16:
        raise RuntimeError("Approved diagnostic matrix must have exactly 16 unique cells")
    return output


def _read() -> list[dict]:
    with MANIFEST.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _save(rows: list[dict]) -> None:
    staged = MANIFEST.with_suffix(".csv.tmp")
    with staged.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows({key: row.get(key, "") for key in FIELDS} for row in rows)
    os.replace(staged, MANIFEST)


def _validate(rows: list[dict]) -> None:
    expected = _planned()
    if len(rows) != 16 or any(any(str(row[k]) != str(plan[k]) for k in
                                  ("planned_key", "stage", "architecture", "layout",
                                   "density", "seed", "fault_profile", "sensitivity_factor",
                                   "sensitivity_level", "trace_hash", "reference_cell_id"))
                              for row, plan in zip(rows, expected)):
        raise RuntimeError("Diagnostic manifest differs from the approved 16-cell matrix")
    spec = json.loads(SPEC.read_text(encoding="utf-8"))
    if spec["frozen_commit"] != "3066e2d5822f94595aa7a7617a3e8bd2e0b645e1":
        raise RuntimeError("Frozen baseline identity changed")
    if spec["trace_manifest_sha256"] != base._sha(
            (FROZEN / "TRACE_MANIFEST.json").read_bytes()):
        raise RuntimeError("Frozen trace manifest changed")
    if any(row["code_commit"] and row["code_commit"] != spec["implementation_commit"]
           for row in rows):
        raise RuntimeError("Diagnostic cell implementation differs from frozen diagnostic spec")


def _checkpoint(rows: list[dict], blocker: str | None = None) -> None:
    complete = sum(row.get("status") == "completed_verified" for row in rows)
    base._write_atomic(STATUS, {
        "diagnostic_id": "hrw-ps-recovery-v2-16-cell",
        "implementation_commit": _commit(), "expected_cells": 16,
        "completed_verified_cells": complete, "pending_cells": 16 - complete,
        "active_cell": next((row["planned_key"] for row in rows
                             if row.get("status") != "completed_verified"), None),
        "active_blocker": blocker, "last_progress_utc": _now(),
        "safe_resume_command": f"& '{sys.executable}' scripts/run_hrw_recovery_diagnostic.py resume",
        "output_dir": str(DIAG),
    })


@contextmanager
def _lock():
    token = {"pid": os.getpid(), "commit": _commit(),
             "purpose": "16-cell HRW-PS diagnostic", "started_at_utc": _now()}
    try:
        fd = os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise RuntimeError("Diagnostic lock exists; verify owner before manual recovery") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(token, handle)
    try:
        yield
    finally:
        if LOCK.exists() and json.loads(LOCK.read_text(encoding="utf-8")) == token:
            LOCK.unlink()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("initialize", "validate", "status", "run",
                                            "resume", "verify"))
    parser.add_argument("--max-cells", type=int, default=None)
    args = parser.parse_args()
    _configure_base()
    if args.command == "initialize":
        if DIAG.exists():
            raise FileExistsError("Diagnostic output directory already exists")
        DIAG.mkdir(parents=True)
        base.CELLS.mkdir()
        rows = _planned()
        _save(rows)
        base._write_atomic(SPEC, {
            "diagnostic_id": "hrw-ps-recovery-v2-16-cell",
            "implementation_commit": _commit(),
            "frozen_commit": "3066e2d5822f94595aa7a7617a3e8bd2e0b645e1",
            "frozen_campaign": str(FROZEN), "expected_cells": 16,
            "trace_manifest_sha256": base._sha((FROZEN / "TRACE_MANIFEST.json").read_bytes()),
            "matrix": {"architectures": ARCHITECTURES, "densities": DENSITIES,
                       "seed": SEED, "profiles": PROFILES},
            "scientific_config": "frozen baseline per matching Dataset C reference cell",
        })
        _checkpoint(rows)
        print(json.dumps({"initialized": len(rows), "output_dir": str(DIAG)}))
        return 0
    rows = _read()
    _validate(rows)
    if args.command in {"validate", "status", "verify"}:
        verified = sum(row["status"] == "completed_verified" and
                       base._verify_output(Path(row["output_dir"]), row, row["code_commit"])
                       for row in rows)
        recorded = sum(row["status"] == "completed_verified" for row in rows)
        if verified != recorded:
            raise RuntimeError("A completed diagnostic cell failed checkpoint verification")
        print(json.dumps({"verified": verified, "planned": 16, "pending": 16 - verified}))
        return 0
    if args.max_cells is not None and args.max_cells < 1:
        raise ValueError("--max-cells must be positive")
    if (any(row["status"] != "completed_verified" for row in rows)
            and _commit() != json.loads(SPEC.read_text(encoding="utf-8"))["implementation_commit"]):
        raise RuntimeError("Pending diagnostic cells require the recorded implementation commit")
    changed = subprocess.check_output(["git", "-C", str(ROOT), "status", "--porcelain",
                                       "--", "src", "scripts"], text=True).strip()
    if changed:
        raise RuntimeError("Commit source before diagnostic execution")
    with _lock():
        done = 0
        for row in rows:
            if row["status"] == "completed_verified":
                if not base._verify_output(Path(row["output_dir"]), row, row["code_commit"]):
                    raise RuntimeError("Previously completed diagnostic cell failed verification")
                continue
            _checkpoint(rows)
            try:
                resource = base._run_cell(row, _commit(), "hrw-ps-recovery-v2-16-cell")
            except BaseException as exc:
                row["status"] = "failed"
                row["retry_count"] = str(int(row.get("retry_count") or 0) + 1)
                row["last_error"] = str(exc)
                _save(rows)
                _checkpoint(rows, str(exc))
                raise
            _save(rows)
            _checkpoint(rows)
            print(json.dumps({"verified_cell": row["cell_id"],
                              "architecture": row["architecture"],
                              "density": row["density"], "profile": row["fault_profile"],
                              "free_ram_bytes": resource["available_ram_bytes"],
                              "free_disk_bytes": resource["free_disk_bytes"]}), flush=True)
            done += 1
            if args.max_cells is not None and done >= args.max_cells:
                break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
