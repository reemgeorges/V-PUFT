"""Isolated, resource-gated C8 baseline replay for equivalence diagnosis."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import multiprocessing
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from dataclasses import asdict, is_dataclass, replace
from enum import Enum
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

MIN_RAM = 2 * 1024**3
MIN_FREE_DISK = 20_000_000_000


def available_memory_bytes() -> int:
    """Return available host RAM, bounded by cgroup headroom when present."""
    if sys.platform == "win32":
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
    meminfo = Path("/proc/meminfo")
    if not meminfo.exists():
        raise OSError("Available RAM cannot be measured on this host")
    values = dict(line.split(":", 1) for line in meminfo.read_text().splitlines() if ":" in line)
    available = int(values["MemAvailable"].strip().split()[0]) * 1024
    limit = Path("/sys/fs/cgroup/memory.max")
    usage = Path("/sys/fs/cgroup/memory.current")
    if limit.exists() and usage.exists() and limit.read_text().strip() != "max":
        available = min(available, int(limit.read_text()) - int(usage.read_text()))
    return max(0, available)


def _jsonable(value):
    if is_dataclass(value):
        return _jsonable(asdict(value))
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_jsonable(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _write(path: Path, value) -> None:
    path.write_text(json.dumps(_jsonable(value), ensure_ascii=False,
                               sort_keys=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def _worker(trace_manifest: str, density: int, seed: int, architecture_name: str,
            staging: str, code_commit: str, hrw_fault_profile: str,
            hrw_delivery_timeout_seconds: float | None,
            hrw_progress_timeout_seconds: float | None, connection,
            cell: dict | None = None) -> None:
    try:
        from vpuft.architectures.centralized import CentralizedVPUFT
        from vpuft.architectures.distributed_extension import DistributedRSUExtendedVPUFT
        from vpuft.architectures.original_fault import DistributedOriginalFaultVPUFT
        from vpuft.architectures.hrw_ps import DistributedHRWPSVPUFT
        from vpuft.crypto import KeyRegistry
        from vpuft.final_rsu8 import build_primary_original_evidence_config, build_hrw_ps_config
        from vpuft.final_cell_config import build_effective_cell_config
        from vpuft.final_trace import load_verified_c8_events, load_verified_paired_c6_case_times
        from vpuft.final_central_crn import central_availability_draws, paired_central_availability
        from vpuft.hrw_recovery import HRWPSSettings
        from vpuft.metrics import decision_metrics
        from vpuft.trace import build_trace_bundle

        events, trace_hash = load_verified_c8_events(trace_manifest, density, seed)
        if cell is None:
            base = (build_hrw_ps_config() if architecture_name == "A2"
                    else build_primary_original_evidence_config())
            config = (replace(base, network=replace(
                base.network, central_backhaul_extra_latency_ms=100.0))
                if architecture_name == "A0" else base)
            cell_settings = None
        else:
            if cell["architecture"] != architecture_name or cell["density"] != density or cell["seed"] != seed:
                raise ValueError("Cell identity differs from worker inputs")
            config, cell_settings = build_effective_cell_config(cell)
        keys = KeyRegistry(config.security.deterministic_master_seed)
        bundle = build_trace_bundle(events, keys, window_seconds=15.0)
        cases = bundle.rsu_cases
        if not cases or bundle.seed != seed:
            raise ValueError("C8 replay has no matching runtime RSU cases")
        fault_settings = (HRWPSSettings(
            fault_profile=hrw_fault_profile,
            delivery_timeout_seconds=hrw_delivery_timeout_seconds,
            progress_timeout_seconds=hrw_progress_timeout_seconds,
        ) if cell is None and (architecture_name == "A2" or
             (architecture_name == "A1" and hrw_fault_profile != "normal"))
             else cell_settings)
        architecture = (CentralizedVPUFT(config, keys) if architecture_name == "A0"
                        else DistributedHRWPSVPUFT(
                            config, keys, settings=fault_settings,
                            diagnostic_events_enabled=bool(cell and (
                                cell["stage"] == "diagnostic" or
                                cell.get("diagnostic_events_enabled", False))))
                        if architecture_name == "A2"
                        else DistributedOriginalFaultVPUFT(config, keys, settings=fault_settings)
                        if fault_settings else DistributedRSUExtendedVPUFT(config, keys))
        qualifications = []
        original_qualify = architecture.engine.qualify

        def record_qualification(case, now):
            result = original_qualify(case, now)
            qualifications.append({"case_id": case.case_id, "time": now,
                                   "qualified": result.qualified, "reason": result.reason,
                                   "decision_margin": result.decision_margin})
            return result

        architecture.engine.qualify = record_qualification
        started = time.monotonic()
        if architecture_name == "A0":
            paired_times = load_verified_paired_c6_case_times(trace_manifest, density, seed)
            paired_times.update({case.case_id: float(case.opened_at) for case in cases})
            draws = central_availability_draws(paired_times, seed)
            with paired_central_availability(draws, cases, expected_seed=seed + 911):
                result = architecture.run(cases, seed)
        else:
            result = architecture.run(cases, seed)
        wall_seconds = time.monotonic() - started
        if len(result.decisions) != len(cases):
            raise RuntimeError("Replay did not return one decision per case")
        truth = {case.case_id: bool(case.ground_truth_malicious) for case in cases}
        opened = {case.case_id: float(case.opened_at) for case in cases}
        metrics = decision_metrics(result, truth, opened)
        metrics["host_wall_seconds"] = wall_seconds
        metrics["case_count"] = len(cases)
        context = {"code_commit": code_commit, "architecture": architecture_name,
                   "layout": "C8", "density": density, "seed": seed,
                   "trace_hash": trace_hash,
                   "effective_config_sha256": hashlib.sha256(json.dumps(
                       _jsonable(config), ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")).encode("utf-8")).hexdigest(),
                   "profile": ("hrw_ps_recovery_pilot" if architecture_name == "A2"
                               and fault_settings and fault_settings.recovery_enabled
                               else "hrw_ps_normal_path_only" if architecture_name == "A2"
                               else "original_coordinator_fault_pilot" if fault_settings
                               else "primary_original_evidence"),
                   "pilot_only": cell is None,
                   "campaign_cell": cell is not None,
                   "stage": cell["stage"] if cell else None,
                   "sensitivity_factor": cell.get("sensitivity_factor", "") if cell else None,
                   "sensitivity_level": cell.get("sensitivity_level", "baseline") if cell else None,
                   "coordinator_fault_settings": _jsonable(fault_settings) if fault_settings else None,
                   "coordinator_fault_settings_sha256": (hashlib.sha256(json.dumps(
                       _jsonable(fault_settings), sort_keys=True,
                       separators=(",", ":")).encode("utf-8")).hexdigest()
                       if fault_settings else None),
                   "central_availability_crn_policy": (
                       "union_case_id_sorted_open_time_case_id_v1" if architecture_name == "A0"
                       else "not_applicable")}
        destination = Path(staging)
        _write(destination / "RUN_CONTEXT.json", context)
        _write(destination / "metrics.json", metrics)
        _write(destination / "decisions.json", result.decisions)
        _write(destination / "evidence.json", result.evidence_rows)
        _write(destination / "consensus.json", result.consensus)
        _write(destination / "extension_metrics.json", result.extension_metrics)
        if cell and architecture_name == "A2" and (
                cell["stage"] == "diagnostic" or
                cell.get("diagnostic_events_enabled", False)):
            _write(destination / "diagnostic_events.json", result.diagnostic_events)
        _write(destination / "messages.json", result.messages)
        _write(destination / "qualifications.json", qualifications)
        _write(destination / "cases.json", [
            {"case_id": case.case_id, "vehicle_id": case.vehicle_id,
             "opened_at": case.opened_at, "ground_truth_malicious": case.ground_truth_malicious,
             "attestations": [{"attestation_id": att.attestation_id,
                               "observation_root_id": att.observation_root_id,
                               "source_id": att.source_id, "observed_at": att.observed_at,
                               "signature": att.signature} for att in case.attestations]}
            for case in cases])
        hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                  for path in destination.iterdir() if path.is_file()}
        _write(destination / "OUTPUT_SHA256.json", hashes)
        connection.send(("ok", len(cases)))
    except BaseException:
        connection.send(("error", traceback.format_exc()))
    finally:
        connection.close()


def run_pilot(trace_manifest: Path, density: int, seed: int, architecture: str,
              output: Path, *, timeout_seconds: int = 900,
              hrw_fault_profile: str = "normal",
              hrw_delivery_timeout_seconds: float | None = None,
              hrw_progress_timeout_seconds: float | None = None) -> None:
    if architecture not in {"A0", "A1", "A2"}:
        raise ValueError("Pilot architecture must be A0, A1, or A2")
    if timeout_seconds <= 0:
        raise ValueError("Timeout must be positive")
    if architecture == "A0" and (hrw_fault_profile != "normal" or
                                  hrw_delivery_timeout_seconds is not None or
                                  hrw_progress_timeout_seconds is not None):
        raise ValueError("Coordinator fault settings require distributed architecture")
    if architecture == "A1" and hrw_fault_profile == "normal" and (
            hrw_delivery_timeout_seconds is not None or
            hrw_progress_timeout_seconds is not None):
        raise ValueError("Normal A1 must use its frozen baseline configuration")
    trace_manifest = Path(trace_manifest).resolve()
    output = Path(output).resolve()
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(output.parent).free < MIN_FREE_DISK:
        raise RuntimeError("20 GB disk reserve gate failed")
    available = available_memory_bytes()
    if available < MIN_RAM:
        raise RuntimeError(f"2 GiB RAM gate failed: available={available}")
    code_commit = subprocess.check_output(
        ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-C", str(ROOT), "rev-parse", "HEAD"],
        text=True).strip()
    staging = Path(tempfile.mkdtemp(prefix=".baseline-pilot-", dir=output.parent))
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    process = ctx.Process(target=_worker, args=(str(trace_manifest), density, seed,
                                                architecture, str(staging), code_commit,
                                                hrw_fault_profile,
                                                hrw_delivery_timeout_seconds,
                                                hrw_progress_timeout_seconds, child))
    process.start()
    child.close()
    process.join(timeout_seconds)
    if process.is_alive():
        process.terminate()
        process.join(10)
        raise TimeoutError(f"Baseline pilot exceeded {timeout_seconds} seconds; staging={staging}")
    if not parent.poll():
        raise RuntimeError(f"Baseline pilot exited without status: exit={process.exitcode}; staging={staging}")
    status, detail = parent.recv()
    parent.close()
    if status != "ok" or process.exitcode != 0:
        raise RuntimeError(f"Baseline pilot failed; staging={staging}: {detail}")
    os.replace(staging, output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace-manifest", type=Path, required=True)
    parser.add_argument("--density", type=int, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--architecture", choices=("A0", "A1", "A2"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=900)
    parser.add_argument("--hrw-fault-profile", default="normal",
                        choices=("normal", "coordinator_crash", "ack_then_stall", "transient_delay"))
    parser.add_argument("--hrw-delivery-timeout-seconds", type=float)
    parser.add_argument("--hrw-progress-timeout-seconds", type=float)
    args = parser.parse_args()
    run_pilot(args.trace_manifest, args.density, args.seed, args.architecture,
              args.output, timeout_seconds=args.timeout_seconds,
              hrw_fault_profile=args.hrw_fault_profile,
              hrw_delivery_timeout_seconds=args.hrw_delivery_timeout_seconds,
              hrw_progress_timeout_seconds=args.hrw_progress_timeout_seconds)
    print(args.output.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
