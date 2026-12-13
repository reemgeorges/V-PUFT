"""Sequential, resumable Dataset C runner with one isolated child per cell.

Run from the repository root with the approved Python environment. The runner
never treats pilot outputs as Dataset C cells.
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import hashlib
import json
import multiprocessing
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from scripts.final_baseline_pilot import (  # noqa: E402
    MIN_FREE_DISK, MIN_RAM, _worker, available_memory_bytes,
)
from vpuft.final_campaign_matrix import build_campaign_cells  # noqa: E402
from vpuft.final_cell_config import build_effective_cell_config  # noqa: E402

CAMPAIGN = ROOT / "results" / "final_rsu8_hrw_campaign"
SPEC = CAMPAIGN / "CAMPAIGN_SPEC.json"
TRACE_MANIFEST = CAMPAIGN / "TRACE_MANIFEST.json"
MANIFEST = CAMPAIGN / "RUN_MANIFEST.csv"
STATUS = CAMPAIGN / "RUN_STATUS.json"
ERROR_LOG = CAMPAIGN / "ERROR_LOG.jsonl"
LOCK = CAMPAIGN / "CAMPAIGN.lock"
CELLS = CAMPAIGN / "cells"
TIMEOUT_SECONDS = 900
FIELDNAMES = (
    "planned_key", "stage", "architecture", "layout", "density", "seed",
    "fault_profile", "sensitivity_factor", "sensitivity_level", "trace_hash",
    "status", "cell_id", "code_commit", "effective_config_hash", "output_dir",
    "retry_count", "last_error",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _write_atomic(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    staged = path.with_suffix(path.suffix + ".tmp")
    staged.write_text(json.dumps(value, sort_keys=True, indent=2,
                                 ensure_ascii=False, allow_nan=False) + "\n",
                      encoding="utf-8")
    os.replace(staged, path)


def _commit() -> str:
    return subprocess.check_output(
        ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-C", str(ROOT),
         "rev-parse", "HEAD"], text=True,
    ).strip()


def _load_rows() -> list[dict]:
    with MANIFEST.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _save_rows(rows: list[dict]) -> None:
    staged = MANIFEST.with_suffix(".csv.tmp")
    with staged.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows({name: row.get(name, "") for name in FIELDNAMES} for row in rows)
    os.replace(staged, MANIFEST)


def _effective_hash(row: dict) -> str:
    config, settings = build_effective_cell_config(row)
    return _sha(_canonical({"research_config": asdict(config),
                            "coordinator_settings": asdict(settings) if settings else None}))


def _cell_id(row: dict, commit: str, effective_hash: str, campaign_id: str) -> str:
    return _sha(_canonical({
        "campaign_id": campaign_id, "code_commit": commit,
        "architecture": row["architecture"], "layout": row["layout"],
        "density": int(row["density"]), "seed": int(row["seed"]),
        "fault_profile": row["fault_profile"],
        "sensitivity_factor": row["sensitivity_factor"],
        "sensitivity_level": row["sensitivity_level"],
        "effective_config_hash": effective_hash, "trace_hash": row["trace_hash"],
    }))


def _verify_output(directory: Path, row: dict, commit: str) -> bool:
    manifest = directory / "OUTPUT_SHA256.json"
    context = directory / "RUN_CONTEXT.json"
    identity = directory / "CELL_IDENTITY.json"
    if not (manifest.is_file() and context.is_file() and identity.is_file()):
        return False
    try:
        hashes = json.loads(manifest.read_text(encoding="utf-8"))
        if not hashes or any(not (directory / name).is_file() or
                             _sha((directory / name).read_bytes()) != expected
                             for name, expected in hashes.items()):
            return False
        ctx = json.loads(context.read_text(encoding="utf-8"))
        ident = json.loads(identity.read_text(encoding="utf-8"))
        return (ctx.get("code_commit") == commit
                and ctx.get("trace_hash") == row["trace_hash"]
                and ctx.get("campaign_cell") is True
                and ident.get("cell_id") == row["cell_id"]
                and ident.get("effective_config_hash") == row["effective_config_hash"])
    except (OSError, ValueError, TypeError):
        return False


def _resource() -> dict:
    ram = available_memory_bytes()
    disk = shutil.disk_usage(CAMPAIGN).free
    return {"measured_at_utc": _now(), "environment_identifier":
            f"local-{platform.system().lower()}", "available_ram_bytes": ram,
            "free_disk_bytes": disk, "required_ram_bytes": MIN_RAM,
            "required_free_disk_bytes": MIN_FREE_DISK,
            "cell_resource_gate_passed": ram >= MIN_RAM and disk >= MIN_FREE_DISK}


def _working_set_bytes(pid: int) -> int | None:
    """Sample child resident memory without an optional third-party package."""
    if sys.platform == "win32":
        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]
        kernel = ctypes.windll.kernel32
        kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        kernel.OpenProcess.restype = ctypes.c_void_p
        handle = kernel.OpenProcess(0x0400, 0, pid)
        if not handle:
            return None
        try:
            counters = Counters()
            counters.cb = ctypes.sizeof(Counters)
            if not ctypes.windll.psapi.GetProcessMemoryInfo(
                    handle, ctypes.byref(counters), counters.cb):
                return None
            return int(counters.WorkingSetSize)
        finally:
            kernel.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel.CloseHandle(handle)
    status = Path(f"/proc/{pid}/status")
    if status.exists():
        for line in status.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    return None


def _process_exists(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


@contextmanager
def _exclusive_lock():
    payload = {"pid": os.getpid(), "created_at_utc": _now(),
               "code_commit": _commit(), "purpose": "V-PUFT Dataset C campaign"}
    while True:
        try:
            fd = os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            break
        except FileExistsError:
            original = LOCK.read_bytes()
            try:
                previous = json.loads(original)
                pid = int(previous["pid"])
            except (ValueError, KeyError, TypeError):
                raise RuntimeError("Campaign lock is malformed; inspect it manually")
            if _process_exists(pid):
                raise RuntimeError(f"Campaign is already locked by live PID {pid}")
            if LOCK.read_bytes() != original:
                raise RuntimeError("Campaign lock changed during stale-lock verification")
            LOCK.unlink()
    try:
        yield
    finally:
        if LOCK.exists():
            try:
                if json.loads(LOCK.read_text(encoding="utf-8")) == payload:
                    LOCK.unlink()
            except (OSError, ValueError):
                pass


def _status(rows: list[dict], *, active: dict | None = None,
            resource: dict | None = None, blocker: str | None = None) -> dict:
    prior = json.loads(STATUS.read_text(encoding="utf-8")) if STATUS.exists() else {}
    counts = {}
    for row in rows:
        stage = row["stage"]
        entry = counts.setdefault(stage, {"planned": 0, "completed_verified": 0})
        entry["planned"] += 1
        entry["completed_verified"] += row["status"] == "completed_verified"
    completed = sum(row["status"] == "completed_verified" for row in rows)
    failures = sum(row["status"] == "failed" for row in rows)
    prior.update({
        "current_commit": _commit(), "current_phase": "Dataset C campaign execution",
        "current_environment_identifier": f"local-{platform.system().lower()}",
        "active_runner_identity": {"pid": os.getpid()} if active else None,
        "active_cell": (active.get("cell_id") or active["planned_key"]) if active else None,
        "expected_cells": len(rows), "completed_verified_cells": completed,
        "failed_cells": failures, "pending_cells": len(rows) - completed,
        "status_by_sensitivity_factor": counts,
        "last_progress_timestamp_utc": _now(),
        "resource_state": resource or prior.get("resource_state"),
        "active_blocker": blocker,
        "retry_count": sum(int(row.get("retry_count") or 0) for row in rows),
        "exact_safe_resume_command":
        f"& '{Path(sys.executable).resolve()}' scripts/run_final_campaign.py resume",
        "durable_output_location": str(CAMPAIGN),
        "next_required_action": "Resume the next unverified Dataset C cell",
        "scientific_results_present": completed > 0,
    })
    _write_atomic(STATUS, prior)
    return prior


def _validate_matrix(rows: list[dict]) -> None:
    spec = json.loads(SPEC.read_text(encoding="utf-8"))
    expected = build_campaign_cells()
    if len(rows) != spec["expected_cells"] or len(expected) != 582:
        raise RuntimeError("Campaign row count differs from the frozen 582-cell matrix")
    keys = [row["planned_key"] for row in rows]
    if len(set(keys)) != 582:
        raise RuntimeError("Duplicate planned cell identity")
    for row, cell in zip(rows, expected):
        if any(str(row[name]) != str(cell[name]) for name in (
            "stage", "architecture", "layout", "density", "seed", "fault_profile",
            "sensitivity_factor", "sensitivity_level")):
            raise RuntimeError("Campaign manifest differs from the preregistered matrix")
        if len(row["trace_hash"]) != 64:
            raise RuntimeError("Missing trace hash")
    if _sha(_canonical(json.loads(TRACE_MANIFEST.read_text(encoding="utf-8")))) != spec["trace_manifest_sha256"]:
        raise RuntimeError("Trace manifest changed from preregistration")


def _run_cell(row: dict, commit: str, campaign_id: str) -> dict:
    resource = _resource()
    if not resource["cell_resource_gate_passed"]:
        raise RuntimeError("2 GiB RAM or 20 GB disk reserve gate failed")
    effective_hash = _effective_hash(row)
    cell_id = _cell_id(row, commit, effective_hash, campaign_id)
    row.update({"cell_id": cell_id, "code_commit": commit,
                "effective_config_hash": effective_hash,
                "output_dir": str(CELLS / cell_id)})
    output = CELLS / cell_id
    if output.exists():
        if _verify_output(output, row, commit):
            row["status"] = "completed_verified"
            return resource
        raise RuntimeError("Existing cell directory failed SHA or identity validation")
    staging = Path(tempfile.mkdtemp(prefix=f".cell-{cell_id[:12]}-", dir=CELLS))
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    cell = {name: row[name] for name in (
        "stage", "architecture", "layout", "density", "seed", "fault_profile",
        "sensitivity_factor", "sensitivity_level")}
    cell["density"] = int(cell["density"])
    cell["seed"] = int(cell["seed"])
    if row.get("diagnostic_events_enabled"):
        cell["diagnostic_events_enabled"] = True
    process = ctx.Process(target=_worker, args=(
        str(TRACE_MANIFEST), cell["density"], cell["seed"], cell["architecture"],
        str(staging), commit, cell["fault_profile"], None, None, child, cell,
    ))
    process.start()
    child.close()
    started = time.monotonic()
    peak_working_set = 0
    while process.is_alive() and time.monotonic() - started < TIMEOUT_SECONDS:
        sampled = _working_set_bytes(process.pid)
        if sampled is not None:
            peak_working_set = max(peak_working_set, sampled)
        process.join(0.1)
    wall_seconds = time.monotonic() - started
    if process.is_alive():
        process.terminate()
        process.join(10)
        raise TimeoutError(f"Cell exceeded {TIMEOUT_SECONDS}s; staging={staging}")
    if not parent.poll():
        raise RuntimeError(f"Cell child exited without status: {process.exitcode}; staging={staging}")
    outcome, detail = parent.recv()
    parent.close()
    if outcome != "ok" or process.exitcode != 0:
        raise RuntimeError(f"Cell failed; staging={staging}: {detail}")
    identity = {"cell_id": cell_id, "campaign_id": campaign_id,
                "code_commit": commit, "effective_config_hash": effective_hash,
                "trace_hash": row["trace_hash"], "planned_key": row["planned_key"],
                "resource_preflight": resource,
                "resource_diagnostics": {
                    "wall_seconds": wall_seconds,
                    "sampled_peak_working_set_bytes": peak_working_set,
                    "sample_interval_seconds": 0.1,
                    "output_bytes": sum(path.stat().st_size for path in staging.iterdir()
                                        if path.is_file()),
                }}
    _write_atomic(staging / "CELL_IDENTITY.json", identity)
    hashes = json.loads((staging / "OUTPUT_SHA256.json").read_text(encoding="utf-8"))
    hashes["CELL_IDENTITY.json"] = _sha((staging / "CELL_IDENTITY.json").read_bytes())
    _write_atomic(staging / "OUTPUT_SHA256.json", hashes)
    if not _verify_output(staging, row, commit):
        raise RuntimeError(f"New cell failed output validation; staging={staging}")
    os.replace(staging, output)
    row["status"] = "completed_verified"
    return resource


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=(
        "initialize", "validate", "dry-run", "status", "run", "resume", "verify"))
    parser.add_argument("--max-cells", type=int, default=None)
    args = parser.parse_args()
    rows = _load_rows()
    _validate_matrix(rows)
    spec = json.loads(SPEC.read_text(encoding="utf-8"))
    if args.command in {"initialize", "validate", "dry-run", "status", "verify"}:
        verified = 0
        for row in rows:
            if row["status"] == "completed_verified":
                if not _verify_output(Path(row["output_dir"]), row, row["code_commit"]):
                    raise RuntimeError(f"Recorded completed cell failed verification: {row['planned_key']}")
                verified += 1
        print(json.dumps({"command": args.command, "planned": len(rows),
                          "verified": verified, "pending": len(rows) - verified,
                          "next": next((row["planned_key"] for row in rows
                                        if row["status"] != "completed_verified"), None)}))
        return 0
    if args.max_cells is not None and args.max_cells < 1:
        raise ValueError("--max-cells must be positive")
    CELLS.mkdir(parents=True, exist_ok=True)
    with _exclusive_lock():
        commit = _commit()
        changed_code = subprocess.check_output(
            ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-C", str(ROOT),
             "status", "--porcelain", "--", "src", "scripts"], text=True,
        ).strip()
        if changed_code:
            raise RuntimeError("Commit and validate source code before Dataset C execution")
        processed = 0
        for row in rows:
            if row["status"] == "completed_verified":
                if row["code_commit"] != commit:
                    raise RuntimeError("Completed Dataset C cells use a different code commit")
                if not _verify_output(Path(row["output_dir"]), row, row["code_commit"]):
                    raise RuntimeError(f"Completed output failed validation: {row['planned_key']}")
                continue
            if row["status"] == "failed" and int(row.get("retry_count") or 0) >= 2:
                continue
            _status(rows, active=row)
            try:
                resource = _run_cell(row, commit, spec["campaign_id"])
            except BaseException as exc:
                row["status"] = "failed"
                row["retry_count"] = str(int(row.get("retry_count") or 0) + 1)
                row["last_error"] = str(exc)
                with ERROR_LOG.open("a", encoding="utf-8") as log:
                    log.write(json.dumps({"time_utc": _now(),
                                          "planned_key": row["planned_key"],
                                          "error": traceback.format_exc()},
                                         ensure_ascii=False) + "\n")
                _save_rows(rows)
                _status(rows, blocker=str(exc))
                raise
            _save_rows(rows)
            _status(rows, resource=resource)
            _write_atomic(CAMPAIGN / "RESOURCE_PROFILE.json", resource)
            processed += 1
            print(json.dumps({"completed_this_run": processed,
                              "cell_id": row["cell_id"],
                              "stage": row["stage"],
                              "architecture": row["architecture"]}), flush=True)
            if args.max_cells is not None and processed >= args.max_cells:
                break
    return 0


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
