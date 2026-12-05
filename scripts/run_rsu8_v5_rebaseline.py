"""Prospective V5 replay on the frozen C6/C8 sensing traces.

This runner writes only to a new result tree. It never regenerates or edits the
completed V4 campaign's inputs or outputs.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import multiprocessing
import queue
import shutil
import sys
import threading
import time
import traceback
from dataclasses import asdict, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vpuft.architectures.distributed_extension import replica_membership
from vpuft.config import load_config

from scripts.rsu8_rebaseline_harness import build_stage_cells
from scripts.run_rsu8_rebaseline import (
    _trace_archive_ok,
    atomic_json,
    canonical_sha,
    effective_variants,
    execute_architecture_cell,
    load_rows,
    save_rows,
    sha,
    tree_bytes,
)

HISTORICAL_CONFIG = ROOT / "results/urban_roundabout_campaign_corrected_final/effective_config.json"
OUTPUT_ROOT = ROOT / "results/rsu8_v5_rebaseline"
PRIMARY_PROFILE = "primary_original_evidence"
SIGNED_PROFILE = "signed_evidence_availability"
VALIDATORS = ("rsu-1", "rsu-2", "rsu-3", "rsu-4", "rsu-5")
SENSING_ONLY = ("rsu-6", "rsu-7", "rsu-8")
EPOCH = "rsu8-v5-primary-fixed-epoch-v1"
MAX_ACTIVE_SECONDS = 6 * 60 * 60
MAX_CELL_SECONDS = 15 * 60
MAX_OUTPUT_BYTES = 10_000_000_000
MIN_FREE_BYTES = 20_000_000_000
MIN_AVAILABLE_PHYSICAL_MEMORY_BYTES = 2 * 1024**3


class InsufficientPhysicalMemory(RuntimeError):
    """A cell was not started because the host RAM gate failed."""


def build_v5_baseline(*, profile: str = PRIMARY_PROFILE):
    if profile not in {PRIMARY_PROFILE, SIGNED_PROFILE}:
        raise ValueError(f"Unknown V5 profile: {profile}")
    base = load_config(HISTORICAL_CONFIG)
    config = replace(
        base,
        pbft=replace(base.pbft, validators=VALIDATORS, max_byzantine=1,
                     quorum_size=4, membership_epoch=EPOCH),
        distributed_extension=replace(
            base.distributed_extension,
            coordinator_strategy=(base.distributed_extension.coordinator_strategy
                                  if profile == PRIMARY_PROFILE else "canonical_case_epoch_hash"),
            coordinator_pool=VALIDATORS,
            membership_epoch=EPOCH,
            sensing_only_rsu_ids=SENSING_ONLY,
            evidence_availability_enabled=(profile == SIGNED_PROFILE),
            simulator_finalization_guard_enabled=False,
        ),
        simulation=replace(base.simulation, rsu_count=8),
    )
    config.validate()
    if config.pbft.resolved_quorum != 4:
        raise RuntimeError("V5 must resolve to a 4/5 quorum")
    if replica_membership(VALIDATORS, 8, SENSING_ONLY) != VALIDATORS:
        raise RuntimeError("Sensing-only RSUs entered the replica set")
    for field in ("weights", "policies", "detector"):
        if getattr(config, field) != getattr(base, field):
            raise RuntimeError(f"Historical decision rule changed: {field}")
    return config


def stage_cells(stage: str) -> list[dict]:
    if stage == "smoke":
        return [dict(variant_id="baseline", density=20, seed=710001,
                     layout="C8", architecture=architecture)
                for architecture in ("C100", "Distributed")]
    stages = {
        "primary": ("pilot", "primary_remaining"),
        "sensitivity": ("sensitivity_pilot", "sensitivity_remaining"),
        "ablation": ("ablation_pilot", "ablation_remaining"),
    }
    if stage not in stages:
        raise ValueError(f"Unknown V5 stage: {stage}")
    return [cell for part in stages[stage] for cell in build_stage_cells(part)]


def _cell_key(cell: dict) -> tuple[str, int, int, str, str]:
    return (str(cell["variant_id"]), int(float(cell["density"])), int(float(cell["seed"])),
            str(cell["layout"]), str(cell["architecture"]))


def pending_cells(cells: list[dict], manifest_rows: list[dict]) -> list[dict]:
    expected = {_cell_key(cell) for cell in cells}
    completed = [_cell_key(row) for row in manifest_rows if row.get("status") == "completed"]
    if len(completed) != len(set(completed)):
        raise RuntimeError("Duplicate completed V5 cells in manifest")
    if not set(completed).issubset(expected):
        raise RuntimeError("Completed V5 cell outside the requested stage")
    return [cell for cell in cells if _cell_key(cell) not in set(completed)]


def enforce_resource_budget(*, active_seconds: float, output_bytes: int, free_bytes: int) -> None:
    if active_seconds >= MAX_ACTIVE_SECONDS:
        raise TimeoutError("V5 six-hour active wall-time cap reached")
    if output_bytes > MAX_OUTPUT_BYTES:
        raise RuntimeError("V5 10 GB output cap reached")
    if free_bytes < MIN_FREE_BYTES:
        raise RuntimeError("V5 20 GB free-space reserve reached")


def available_physical_memory_bytes() -> int | None:
    """Return currently available physical RAM on Windows; other hosts skip this gate."""
    if sys.platform != "win32":
        return None

    class MemoryStatus(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

    status = MemoryStatus()
    status.dwLength = ctypes.sizeof(status)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        raise OSError("GlobalMemoryStatusEx failed")
    return int(status.ullAvailPhys)


def enforce_physical_memory_budget() -> int | None:
    available = available_physical_memory_bytes()
    if available is not None and available < MIN_AVAILABLE_PHYSICAL_MEMORY_BYTES:
        raise InsufficientPhysicalMemory(
            f"V5 physical memory blocker: {available} bytes available; "
            f"requires {MIN_AVAILABLE_PHYSICAL_MEMORY_BYTES} bytes before each cell"
        )
    return available


def _call_in_child(connection, function, args, kwargs) -> None:
    try:
        value = function(*args, **kwargs)
        connection.send(("ok", value))
        # The large result can raise the child's peak during serialization.
        connection.send(("usage", {"peak_working_set_bytes": _peak_working_set_bytes()}))
    except BaseException:
        try:
            connection.send(("error", traceback.format_exc()))
        except (BrokenPipeError, OSError):
            pass
    finally:
        connection.close()


def _peak_working_set_bytes() -> int | None:
    """OS-reported peak physical working set of the current Windows process."""
    if sys.platform != "win32":
        return None

    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

    counters = ProcessMemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    kernel = ctypes.windll.kernel32
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    psapi = ctypes.windll.psapi
    psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
    if not psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        raise OSError("GetProcessMemoryInfo failed")
    return int(counters.PeakWorkingSetSize)


def run_with_timeout(function, *, args=(), kwargs=None, timeout_seconds: float,
                     include_resource_usage: bool = False):
    """Bound computation and result transfer by one parent-observed deadline."""
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe(duplex=False)
    process = context.Process(target=_call_in_child, args=(child, function, args, kwargs or {}))
    process.start()
    child.close()
    response_queue = queue.Queue(maxsize=1)

    def receive_result() -> None:
        try:
            status, value = parent.recv()
            if status == "ok":
                usage_status, usage = parent.recv()
                if usage_status != "usage":
                    raise RuntimeError("V5 child did not return resource usage")
                response_queue.put((status, value, usage))
            else:
                response_queue.put((status, value, {}))
        except (EOFError, OSError, RuntimeError) as exc:
            response_queue.put(("error", f"V5 child result transfer failed: {exc}", {}))

    threading.Thread(target=receive_result, daemon=True).start()
    try:
        try:
            status, value, usage = response_queue.get(timeout=timeout_seconds)
        except queue.Empty:
            process.terminate()
            process.join(5)
            if process.is_alive():
                process.kill()
                process.join(5)
            raise TimeoutError(f"V5 cell timeout after {timeout_seconds} seconds")
        process.join(5)
        if process.is_alive():
            process.terminate()
            process.join(5)
            raise RuntimeError("V5 child did not exit after returning its result")
        if status != "ok":
            raise RuntimeError(f"V5 cell failed in child:\n{value}")
        return (value, usage) if include_resource_usage else value
    finally:
        parent.close()


def reconcile_cell_timing(metric: dict, manifest: dict, *, monotonic_seconds: float,
                          perf_counter_seconds: float) -> tuple[dict, dict]:
    """Use independently observed parent elapsed time for prospective V5 cells."""
    clocks_agree = abs(monotonic_seconds - perf_counter_seconds) <= max(
        1.0, 0.05 * max(monotonic_seconds, perf_counter_seconds)
    )
    if not clocks_agree:
        raise RuntimeError("V5 independent host clocks disagree")
    for row in (metric, manifest):
        row["worker_wall_seconds_diagnostic"] = row.get("wall_seconds")
        row["wall_seconds"] = monotonic_seconds
        row["host_perf_counter_seconds"] = perf_counter_seconds
        row["host_clocks_agree"] = clocks_agree
    return metric, manifest


def run_stage(stage: str, archive_manifest: Path, output_root: Path, *,
              profile: str = PRIMARY_PROFILE, resume: bool = False,
              max_cells: int | None = None) -> dict:
    if max_cells is not None and max_cells <= 0:
        raise ValueError("--max-cells must be a positive integer")
    if stage in {"primary", "sensitivity", "ablation"} and max_cells is None:
        raise ValueError(f"--max-cells is required for the {stage} stage")
    if not archive_manifest.is_file():
        raise FileNotFoundError(archive_manifest)
    output = output_root / stage
    if output.exists() and not resume:
        raise FileExistsError(f"Refusing to overwrite existing V5 output: {output}")
    if resume and not output.is_dir():
        raise FileNotFoundError(f"No V5 stage to resume: {output}")
    base = build_v5_baseline(profile=profile)
    variants = effective_variants(base)
    trace_manifest = json.loads(archive_manifest.read_text(encoding="utf-8"))
    trace_index = {(int(row["density"]), int(row["seed"])): row
                   for row in trace_manifest["traces"]}
    cells = stage_cells(stage)
    required = {(int(cell["density"]), int(cell["seed"])) for cell in cells}
    if not required.issubset(trace_index):
        raise RuntimeError(f"Missing frozen trace pairs: {sorted(required - trace_index.keys())}")
    for key in sorted(required):
        record = trace_index[key]
        if not all(_trace_archive_ok(record["layouts"][layout]) for layout in ("C6", "C8")):
            raise RuntimeError(f"Frozen trace archive failed verification: {key}")
    if not resume:
        output.mkdir(parents=True)
    context = {
        "design": "Scenario5_RSU8_V5_profiled_v1",
        "security_profile": profile,
        "stage": stage,
        "archive_manifest": str(archive_manifest.resolve()),
        "archive_manifest_sha256": sha(archive_manifest),
        "historical_config_sha256": sha(HISTORICAL_CONFIG),
        "effective_baseline_sha256": canonical_sha(asdict(base)),
        "source_sha256": {name: sha(ROOT / name) for name in (
            "scripts/run_rsu8_v5_rebaseline.py",
            "scripts/run_rsu8_rebaseline.py",
            "scripts/rsu8_rebaseline_harness.py",
            "src/vpuft/architectures/distributed_extension.py",
            "src/vpuft/config.py", "src/vpuft/consensus.py",
            "src/vpuft/evidence_announcement.py", "src/vpuft/qualification.py",
            "src/vpuft/sumo/runner.py",
        )},
        "validators": list(VALIDATORS),
        "sensing_only": list(SENSING_ONLY),
        "fault_budget": 1,
        "quorum": 4,
        "expected_cells": len(cells),
        "batch_limit": max_cells,
        "cpu_policy": "diagnostic_only",
        "caps": {"active_wall_seconds": MAX_ACTIVE_SECONDS, "cell_seconds": MAX_CELL_SECONDS,
                 "output_bytes": MAX_OUTPUT_BYTES, "minimum_free_bytes": MIN_FREE_BYTES},
        "status": "running",
    }
    names = (
        "METRICS_BY_SEED", "CASE_DECISIONS", "FIXED_OPPORTUNITIES",
        "DECISION_AVAILABILITY", "COMMON_CASE_UNIVERSE", "CASE_EVIDENCE_DIVERSITY",
        "RUN_MANIFEST",
    )
    if resume:
        saved = json.loads((output / "RUN_CONTEXT.json").read_text(encoding="utf-8"))
        for field in ("design", "security_profile", "stage", "archive_manifest_sha256", "historical_config_sha256",
                      "effective_baseline_sha256", "source_sha256", "validators",
                      "sensing_only", "quorum", "expected_cells"):
            if saved.get(field) != context[field]:
                raise RuntimeError(f"V5 resume context mismatch: {field}")
        tables = {name: load_rows(output / f"{name}.csv") for name in names}
        pending = pending_cells(cells, tables["RUN_MANIFEST"])
        completed_keys = {_cell_key(row) for row in tables["RUN_MANIFEST"]}
        for name in ("METRICS_BY_SEED", "FIXED_OPPORTUNITIES", "CASE_DECISIONS",
                     "DECISION_AVAILABILITY", "COMMON_CASE_UNIVERSE"):
            if not {_cell_key(row) for row in tables[name]}.issubset(completed_keys):
                raise RuntimeError(f"V5 resume found uncheckpointed rows in {name}")
        prior_active = float(saved.get("active_wall_seconds", 0.0))
    else:
        tables = {name: [] for name in names}
        pending = cells
        prior_active = 0.0
    stage_started = time.monotonic()
    context["completed_cells"] = len(tables["RUN_MANIFEST"])
    context["executed_this_invocation"] = 0
    context["remaining_cells"] = len(pending)
    context["active_wall_seconds"] = prior_active
    atomic_json(output / "RUN_CONTEXT.json", context)
    try:
        for cell in pending[:max_cells] if max_cells is not None else pending:
            enforce_resource_budget(
                active_seconds=prior_active + time.monotonic() - stage_started,
                output_bytes=tree_bytes(output),
                free_bytes=shutil.disk_usage(output.resolve().anchor).free,
            )
            enforce_physical_memory_budget()
            key = int(cell["density"]), int(cell["seed"])
            cell_monotonic_start = time.monotonic_ns()
            cell_perf_start = time.perf_counter_ns()
            values, usage = run_with_timeout(
                execute_architecture_cell,
                kwargs=dict(
                    base=base,
                    config=variants[cell["variant_id"]]["config"],
                    variant_id=cell["variant_id"],
                    density=key[0], seed=key[1], layout=cell["layout"],
                    architecture_name=cell["architecture"],
                    trace_record=trace_index[key],
                    expected_validators=VALIDATORS,
                    expected_rsu_count=8,
                ),
                timeout_seconds=MAX_CELL_SECONDS,
                include_resource_usage=True,
            )
            metric, decisions, opportunity, availability, common, manifest, evidence = values
            metric.update(usage)
            manifest.update(usage)
            reconcile_cell_timing(
                metric, manifest,
                monotonic_seconds=(time.monotonic_ns() - cell_monotonic_start) / 1e9,
                perf_counter_seconds=(time.perf_counter_ns() - cell_perf_start) / 1e9,
            )
            tables["METRICS_BY_SEED"].append(metric)
            tables["CASE_DECISIONS"].extend(decisions)
            tables["FIXED_OPPORTUNITIES"].append(opportunity)
            tables["DECISION_AVAILABILITY"].extend(availability)
            tables["COMMON_CASE_UNIVERSE"].extend(common)
            tables["RUN_MANIFEST"].append(manifest)
            tables["CASE_EVIDENCE_DIVERSITY"].extend({**cell, **row} for row in evidence)
            for name, rows in tables.items():
                save_rows(output / f"{name}.csv", rows)
            context["completed_cells"] = len(tables["RUN_MANIFEST"])
            context["executed_this_invocation"] += 1
            context["remaining_cells"] = len(cells) - context["completed_cells"]
            context["active_wall_seconds"] = prior_active + time.monotonic() - stage_started
            atomic_json(output / "RUN_CONTEXT.json", context)
            enforce_resource_budget(
                active_seconds=context["active_wall_seconds"],
                output_bytes=tree_bytes(output),
                free_bytes=shutil.disk_usage(output.resolve().anchor).free,
            )
    except InsufficientPhysicalMemory as exc:
        context.update(status="paused", resource_blocker=str(exc),
                       active_wall_seconds=prior_active + time.monotonic() - stage_started)
        atomic_json(output / "RUN_CONTEXT.json", context)
        return context
    except Exception as exc:
        context.update(status="failed", failure=repr(exc),
                       active_wall_seconds=prior_active + time.monotonic() - stage_started)
        atomic_json(output / "RUN_CONTEXT.json", context)
        raise
    context["status"] = "stage_completed" if context["completed_cells"] == len(cells) else "paused"
    context["active_wall_seconds"] = prior_active + time.monotonic() - stage_started
    atomic_json(output / "RUN_CONTEXT.json", context)
    return context


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay frozen C6/C8 sensing traces under V5")
    parser.add_argument("--stage", required=True, choices=("smoke", "primary", "sensitivity", "ablation"))
    parser.add_argument("--archive-manifest", required=True, type=Path)
    parser.add_argument("--profile", choices=(PRIMARY_PROFILE, SIGNED_PROFILE), default=PRIMARY_PROFILE)
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--max-cells", type=int)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    if args.max_cells is not None and args.max_cells <= 0:
        parser.error("--max-cells must be positive")
    if args.stage in {"primary", "sensitivity", "ablation"} and args.max_cells is None:
        parser.error(f"--max-cells is required for the {args.stage} stage")
    output_root = args.output_root or OUTPUT_ROOT / args.profile
    print(json.dumps(run_stage(args.stage, args.archive_manifest, output_root,
                               profile=args.profile, resume=args.resume,
                               max_cells=args.max_cells), indent=2))


if __name__ == "__main__":
    main()
