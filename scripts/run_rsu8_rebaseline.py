from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, replace
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
os.chdir(ROOT)

from vpuft.architectures import CentralizedVPUFT, DistributedRSUExtendedVPUFT
from vpuft.config import load_config
from vpuft.crypto import KeyRegistry
from vpuft.density_campaign import _assert_transport_causality, _run_measured
from vpuft.metrics import decision_metrics
from vpuft.sumo.density import build_density_scenario
from vpuft.sumo.runner import run_sumo_trace
from vpuft.state_aware_evaluation import state_aware_first_revocation_metrics
from vpuft.trace import build_trace_bundle, read_events_jsonl

from scripts.final_scenario5_ablation_adapter import AblationQualificationAdapter
from scripts.rsu8_rebaseline_harness import (
    build_common_case_universe,
    build_sensitivity_configs,
    build_stage_cells,
    central_availability_draws,
    classify_decision_availability,
    first_qualification_for_case,
    fixed_witness_routing,
    gzip_verify_file,
    paired_central_availability,
    validate_observation_root_identity,
    validate_pbft_profile,
    validate_sensor_layouts,
    validate_shared_input_pair,
)
from scripts.sensitivity_opportunities import (
    build_base_emission_times,
    evaluate_attack_opportunities,
)

BASE_CONFIG = Path("results/urban_roundabout_campaign_corrected_final/effective_config.json")
OUTPUT = ROOT / "results/rsu8_rebaseline"
RAW_DEFAULT = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "VPUFT-RSU8-Rebaseline-2026-11-20"
DENSITIES = (20, 40, 60, 80, 100)
SEEDS = tuple(range(710001, 710011))
WINDOW = 15.0
MAX_ACTIVE_SECONDS = 6 * 60 * 60
MAX_OUTPUT_BYTES = 10_000_000_000
MIN_FREE_BYTES = 20_000_000_000
TEMP_TRACE_HEADROOM_BYTES = 1_000_000_000
EXPECTED_TOTAL_RUNS = 328
LAYOUT_FILES = {
    "C6": ROOT / "configs/rsu8_rebaseline/rsus_c6.json",
    "C8": ROOT / "configs/rsu8_rebaseline/rsus_c8.json",
}
FROZEN_FILES = (
    "results/urban_roundabout_campaign/combined/density_metrics_by_seed.csv",
    "results/urban_roundabout_campaign/combined/density_decisions.csv",
    "results/urban_roundabout_campaign_corrected_final/effective_config.json",
    "results/urban_roundabout_campaign_corrected_final/combined/density_metrics_by_seed.csv",
    "results/urban_roundabout_campaign_corrected_final/combined/density_decisions.csv",
    "docs/final_scenario5_evidence_package/METHOD_B_CORRECTED_FINAL/SCENARIO5_METHOD_B_VERIFIED_METRICS.csv",
    "sumo/urban_roundabout/rsus.json", "sumo/urban_roundabout/attacks.json",
    "sumo/urban_roundabout/urban_roundabout.sumocfg",
    "sumo/urban_roundabout/urban_roundabout.nod.xml",
    "sumo/urban_roundabout/urban_roundabout.edg.xml",
    "sumo/urban_roundabout/urban_roundabout.rou.xml",
    "src/vpuft/sumo/attacks.py", "src/vpuft/sumo/runner.py",
    "src/vpuft/sumo/density.py", "src/vpuft/sumo/detector.py",
    "src/vpuft/architectures/base.py", "src/vpuft/architectures/centralized.py",
    "src/vpuft/architectures/distributed_extension.py", "src/vpuft/domain.py",
    "src/vpuft/consensus.py", "src/vpuft/config.py", "src/vpuft/crypto.py",
    "src/vpuft/evidence.py", "src/vpuft/weighting.py", "src/vpuft/trace.py",
    "src/vpuft/qualification.py", "src/vpuft/density_campaign.py",
    "src/vpuft/metrics.py", "src/vpuft/state_aware_evaluation.py", "src/vpuft/network.py",
)


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_sha(value) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def git(*args: str) -> str:
    return subprocess.check_output(
        ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-C", str(ROOT), *args],
        text=True,
    ).strip()


def atomic_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".tmp-{os.getpid()}")
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(temporary, path)


def save_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".tmp-{os.getpid()}")
    if rows:
        pd.DataFrame(rows).to_csv(temporary, index=False)
    else:
        temporary.write_text("", encoding="utf-8")
    os.replace(temporary, path)


def load_rows(path: Path) -> list[dict]:
    return pd.read_csv(path).to_dict("records") if path.is_file() and path.stat().st_size else []


def tree_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def effective_variants(base) -> dict[str, dict]:
    rows = {"baseline": {"config": base, "factor": "baseline", "level": "baseline", "adapter": "production"}}
    for key, config in build_sensitivity_configs(base).items():
        factor = "freshness_window_seconds" if key.startswith("freshness_") else (
            "position_offset.required_sources" if key.startswith("position_sources_") else "packet_delivery_ratio"
        )
        level = key.rsplit("_", 1)[-1]
        rows[key] = {"config": config, "factor": factor, "level": level, "adapter": "production"}
    rows["ablation_A_report_mass"] = {
        "config": base, "factor": "correlation_suppression_ablation",
        "level": "A_report_mass", "adapter": "AblationQualificationAdapter",
    }
    rows["ablation_C_no_diversity_gates"] = {
        "config": base, "factor": "diversity_gate_ablation",
        "level": "C_no_diversity_gates", "adapter": "AblationQualificationAdapter",
    }
    return rows


def source_hash_manifest() -> dict[str, str]:
    paths = list(FROZEN_FILES) + [
        "docs/rsu8_rebaseline/PREREGISTERED_EXPERIMENT_PLAN.md",
        "docs/rsu8_rebaseline/PRESERVATION_PROVENANCE_MANIFEST.json",
        "docs/rsu8_rebaseline/ARCHITECTURE_TOPOLOGY_AUDIT.md",
        "scripts/run_rsu8_rebaseline.py", "scripts/rsu8_rebaseline_harness.py",
        "scripts/final_scenario5_ablation_adapter.py", "scripts/sensitivity_opportunities.py",
        "configs/rsu8_rebaseline/rsus_c6.json", "configs/rsu8_rebaseline/rsus_c8.json",
        "tests/test_rsu8_rebaseline_harness.py", "tests/test_rsu8_rebaseline_runner.py",
    ]
    return {name: sha(ROOT / name) for name in paths}


def scan_seed_collisions() -> list[dict]:
    """Search historical tracked inputs/manifests for exact new seed fields."""
    seeds = {str(seed) for seed in SEEDS}
    patterns = [
        re.compile(rf'"seed"\s*:\s*({"|".join(seeds)})\b', re.I),
        re.compile(rf'(?:^|,)\s*({"|".join(seeds)})\s*(?:,|$)', re.M),
        re.compile(rf'\bseed[=:_-]({"|".join(seeds)})\b', re.I),
    ]
    scan_roots = [ROOT / name for name in ("docs", "results", "scripts", "configs", "sumo")]
    excluded = {
        (ROOT / "docs/rsu8_rebaseline").resolve(),
        (ROOT / "results/rsu8_rebaseline").resolve(),
        (ROOT / "configs/rsu8_rebaseline").resolve(),
    }
    hits = []
    candidates = set()
    for directory in scan_roots:
        if not directory.exists():
            continue
        for path in directory.rglob("*"):
            if not path.is_file() or any(parent in excluded for parent in path.parents):
                continue
            if path.stat().st_size > 100_000_000 or path.suffix.lower() not in {
                ".json", ".csv", ".md", ".txt", ".yaml", ".yml", ".xml", ".log",
            }:
                continue
            candidates.add(path)
    local_archives = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "VPUFT-Preservation-2026-11-15"
    if local_archives.exists():
        for path in local_archives.rglob("*"):
            name = path.name.lower()
            if path.is_file() and path.suffix.lower() in {".json", ".csv"} and (
                "manifest" in name or "run_context" in name or "metrics_by_seed" in name
            ) and path.stat().st_size <= 100_000_000:
                candidates.add(path)
    for path in sorted(candidates):
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeError, OSError):
            continue
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                label = str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)
                hits.append({"path": label, "seed": match.group(1)})
                break
    return hits


def verify_frozen_hashes() -> dict[str, str]:
    hashes = {name: sha(ROOT / name) for name in FROZEN_FILES}
    manifest = json.loads((ROOT / "docs/rsu8_rebaseline/PRESERVATION_PROVENANCE_MANIFEST.json").read_text(encoding="utf-8"))
    expected = {}
    for dataset in manifest.get("frozen_evidence", []):
        base_path = str(dataset.get("path", "")).rstrip("/")
        for relative, record in dataset.get("representative_files", {}).items():
            expected[f"{base_path}/{relative}".replace("\\", "/")] = str(record["sha256"])
    for name, digest in expected.items():
        if name in hashes and hashes[name].lower() != str(digest).lower():
            raise RuntimeError(f"Frozen artifact hash changed: {name}")
    return hashes


def validate_plan_inputs(base) -> None:
    base.validate()
    if validate_pbft_profile(base) != 3:
        raise RuntimeError("Expected V4 f=1 quorum 3/4")
    if abs(base.network.packet_delivery_ratio - 0.98) > 1e-12:
        raise RuntimeError("Unexpected reference PDR in Dataset B configuration")
    if abs(base.detector.case_window_seconds - WINDOW) > 1e-12:
        raise RuntimeError("Case window differs from the preregistered 15 seconds")
    if any(abs(p.freshness_window_seconds - 15.0) > 1e-12 for p in base.policies.values()):
        raise RuntimeError("Baseline freshness is not 15 seconds")
    if base.policies["position_offset"].required_sources != 2:
        raise RuntimeError("Baseline position_offset source requirement is not two")
    c6 = json.loads(LAYOUT_FILES["C6"].read_text(encoding="utf-8"))
    c8 = json.loads(LAYOUT_FILES["C8"].read_text(encoding="utf-8"))
    validate_sensor_layouts(c6, c8)
    if base.sumo.rsu_file != "rsus.json":
        raise RuntimeError("Runner expects generated layout file named rsus.json")


def build_context(base, raw_root: Path) -> dict:
    branch = git("rev-parse", "--abbrev-ref", "HEAD")
    if branch != "research/rsu8-dual-architecture-2026-11-20":
        raise RuntimeError(f"Wrong experiment branch: {branch}")
    if git("status", "--porcelain"):
        raise RuntimeError("Commit the reviewed preregistration and runner before starting outcomes")
    if git("diff", "--quiet", "HEAD", "--", "src") != "":
        raise RuntimeError("Production source differs from the frozen branch baseline")
    return {
        "design": "Scenario5_RSU8_dual_architecture_rebaseline_2026-11-20_v1",
        "base_branch": branch,
        "execution_commit": git("rev-parse", "HEAD"),
        "accepted_release_commit": "c1878e8d6bef7a44830d8b44d5f55d47d5810f3c",
        "frozen_dataset_b_commit": "0c0c10b3d6cbb2075e430a299e3c18cdf382320a",
        "preregistration_sha256": sha(ROOT / "docs/rsu8_rebaseline/PREREGISTERED_EXPERIMENT_PLAN.md"),
        "source_sha256": source_hash_manifest(),
        "effective_baseline_config_sha256": canonical_sha(asdict(base)),
        "layout_sha256": {name: sha(path) for name, path in LAYOUT_FILES.items()},
        "raw_storage_root": str(raw_root),
        "density": list(DENSITIES), "seeds": list(SEEDS),
        "architecture": ["C100", "Distributed"],
        "layouts": ["C6", "C8"], "expected_architecture_runs": EXPECTED_TOTAL_RUNS,
        "caps": {"wall_seconds": MAX_ACTIVE_SECONDS, "output_bytes": MAX_OUTPUT_BYTES,
                 "minimum_free_bytes": MIN_FREE_BYTES},
    }


def get_base(raw_root: Path, resume: bool):
    base = load_config(ROOT / BASE_CONFIG)
    validate_plan_inputs(base)
    context = build_context(base, raw_root)
    context_path = OUTPUT / "RUN_CONTEXT.json"
    if resume:
        if not context_path.is_file():
            raise RuntimeError("Resume requested without RUN_CONTEXT.json")
        saved = json.loads(context_path.read_text(encoding="utf-8"))
        if saved != context:
            raise RuntimeError("Resume blocked: branch, plan, inputs or effective config changed")
    else:
        if context_path.exists() or (raw_root.exists() and any(raw_root.iterdir())):
            raise RuntimeError("New output target already contains data; use --resume only after audit")
        OUTPUT.mkdir(parents=True, exist_ok=True)
        raw_root.mkdir(parents=True, exist_ok=True)
        atomic_json(context_path, context)
        atomic_json(OUTPUT / "FROZEN_INPUT_HASHES.json", verify_frozen_hashes())
        configs = {}
        for name, record in effective_variants(base).items():
            cfg = record["config"]
            configs[name] = {
                "factor": record["factor"], "level": record["level"],
                "adapter": record["adapter"], "effective_config": asdict(cfg),
                "effective_config_sha256": canonical_sha(asdict(cfg)),
                "security_status": "production_baseline" if name == "baseline" else (
                    "insecure_counterfactual_not_for_deployment" if name.startswith("ablation_") else "sensitivity_only"
                ),
                "architecture_scope": ["C100", "Distributed"],
            }
        atomic_json(OUTPUT / "EFFECTIVE_CONFIGS.json", configs)
        atomic_json(OUTPUT / "TRACE_MANIFEST.json", {"traces": [], "scenarios": []})
        for filename in ("RUN_MANIFEST.csv", "METRICS_BY_SEED.csv", "CASE_DECISIONS.csv",
                         "FIXED_OPPORTUNITIES.csv", "DECISION_AVAILABILITY.csv",
                         "COMMON_CASE_UNIVERSE.csv", "CASE_EVIDENCE_DIVERSITY.csv"):
            save_rows(OUTPUT / filename, [])
    return base, context


def _file_hashes(directory: Path) -> dict[str, str]:
    return {path.relative_to(directory).as_posix(): sha(path)
            for path in sorted(directory.rglob("*")) if path.is_file()}


def prepare_scenarios(base, raw_root: Path, resume: bool) -> dict[tuple[int, str], Path]:
    scenario_manifest_path = OUTPUT / "TRACE_MANIFEST.json"
    manifest = json.loads(scenario_manifest_path.read_text(encoding="utf-8"))
    scenarios = manifest.get("scenarios", [])
    index = {(int(r["density"]), r["layout"]): r for r in scenarios}
    paths = {}
    for density in DENSITIES:
        for layout in ("C6", "C8"):
            key = (density, layout)
            if key in index:
                record = index[key]
                directory = Path(record["path"])
                if not directory.is_dir() or _file_hashes(directory) != record["file_sha256"]:
                    raise RuntimeError(f"Generated scenario integrity mismatch for {key}")
                paths[key] = directory
                continue
            base_parent = raw_root / "generated_scenarios"
            base_parent.mkdir(parents=True, exist_ok=True)
            directory = base_parent / f"density_{density}_{layout}"
            if directory.exists():
                attempt = 2
                while (base_parent / f"density_{density}_{layout}_attempt{attempt:02d}").exists():
                    attempt += 1
                directory = base_parent / f"density_{density}_{layout}_attempt{attempt:02d}"
            density_record = build_density_scenario(
                ROOT / "sumo/urban_roundabout", directory,
                vehicle_count=density,
                attack_vehicle_ratio=base.density_campaign.attack_vehicle_ratio,
                departure_window_seconds=base.density_campaign.departure_window_seconds,
                end_time_seconds=base.sumo.end_time_seconds,
            )
            layout_data = json.loads(LAYOUT_FILES[layout].read_text(encoding="utf-8"))
            (directory / "rsus.json").write_text(json.dumps(layout_data, indent=2), encoding="utf-8")
            record = {
                "density": density, "layout": layout, "path": str(directory.resolve()),
                "builder_manifest": asdict(density_record),
                "layout_sha256": sha(LAYOUT_FILES[layout]),
                "file_sha256": _file_hashes(directory),
            }
            scenarios.append(record)
            index[key] = record
            atomic_json(scenario_manifest_path, {"traces": manifest.get("traces", []), "scenarios": scenarios})
            paths[key] = directory
    # Shared generated road and attack files must differ only at the RSU file.
    for density in DENSITIES:
        c6, c8 = paths[(density, "C6")], paths[(density, "C8")]
        shared = ("urban_roundabout.nod.xml", "urban_roundabout.edg.xml", "urban_roundabout.net.xml",
                  "urban_roundabout.sumocfg", "urban_roundabout.rou.xml", "rsus.add.xml", "attacks.json")
        for name in shared:
            if sha(c6 / name) != sha(c8 / name):
                raise RuntimeError(f"Generated C6/C8 scenario differs outside RSU config: density={density} file={name}")
    return paths


def _trace_archive_ok(record: dict) -> bool:
    directory = Path(record["path"])
    if not directory.is_dir():
        return False
    archive_records = record.get("archived_files", [])
    if not archive_records:
        return False
    for item in archive_records:
        archive = directory / item["archive_name"]
        if not archive.is_file() or sha(archive) != item["archive_sha256"]:
            return False
        check = hashlib.sha256()
        try:
            with gzip.open(archive, "rb") as handle:
                for block in iter(lambda: handle.read(1024 * 1024), b""):
                    check.update(block)
        except (OSError, EOFError):
            return False
        if check.hexdigest() != item["source_sha256"]:
            return False
    for name, digest in record["plain_files"].items():
        if not (directory / name).is_file() or sha(directory / name) != digest:
            return False
    return True


def generate_trace_pair(base, raw_root: Path, scenarios: dict, density: int, seed: int,
                        trace_manifest: dict) -> dict:
    key = (density, seed)
    existing = [r for r in trace_manifest.get("traces", []) if (int(r["density"]), int(r["seed"])) == key]
    if existing:
        if len(existing) != 1 or not all(_trace_archive_ok(r) for r in existing[0]["layouts"].values()):
            raise RuntimeError(f"Existing trace pair fails archive verification: {key}")
        return existing[0]
    layout_records = {}
    for layout in ("C6", "C8"):
        free_before_trace = shutil.disk_usage(raw_root.anchor).free
        if free_before_trace < MIN_FREE_BYTES + TEMP_TRACE_HEADROOM_BYTES:
            raise RuntimeError(
                "Insufficient free-space headroom before SUMO trace: "
                f"{free_before_trace} < {MIN_FREE_BYTES + TEMP_TRACE_HEADROOM_BYTES}"
            )
        directory = raw_root / "traces" / f"density_{density}" / f"seed_{seed}" / layout
        if directory.exists():
            attempt = 2
            while (directory.parent / f"{layout}_attempt{attempt:02d}").exists():
                attempt += 1
            directory = directory.parent / f"{layout}_attempt{attempt:02d}"
        directory.mkdir(parents=True, exist_ok=False)
        run_config = replace(base, sumo=replace(base.sumo, rsu_file="rsus.json"))
        with fixed_witness_routing():
            sumo_record = run_sumo_trace(
                run_config, scenario_directory=scenarios[(density, layout)],
                output_directory=directory, seed=seed,
            )
        if int(sumo_record["counts"]["unique_vehicles_observed"]) != density:
            raise RuntimeError(f"SUMO observed vehicle count differs for {density}/{seed}/{layout}")
        archive_rows = []
        plain_files = {}
        for path in sorted(directory.iterdir()):
            if not path.is_file():
                continue
            if path.suffix.lower() in {".csv", ".jsonl", ".xml"}:
                archive_rows.append(gzip_verify_file(path, remove_source=True))
            else:
                plain_files[path.name] = sha(path)
        normalized_archive = [{
            "archive_name": Path(row["archive_path"]).name,
            "source_name": Path(row["source_path"]).name,
            "source_sha256": row["source_sha256"],
            "archive_sha256": row["archive_sha256"],
            "source_bytes": row["source_bytes"], "archive_bytes": row["archive_bytes"],
        } for row in archive_rows]
        archive_manifest = {
            "density": density, "seed": seed, "layout": layout,
            "sumo_manifest": sumo_record, "archived_files": normalized_archive,
            "plain_files": plain_files,
        }
        atomic_json(directory / "TRACE_ARCHIVE_MANIFEST.json", archive_manifest)
        plain_files["TRACE_ARCHIVE_MANIFEST.json"] = sha(directory / "TRACE_ARCHIVE_MANIFEST.json")
        layout_records[layout] = {
            "path": str(directory.resolve()), "counts": sumo_record["counts"],
            "archived_files": normalized_archive, "plain_files": plain_files,
            "scenario_sha256": sumo_record["scenario_files"],
        }
        if tree_bytes(raw_root) + tree_bytes(OUTPUT) > MAX_OUTPUT_BYTES:
            raise RuntimeError("The preregistered 10 GB stored-output cap was reached")
        free = shutil.disk_usage(raw_root.anchor).free
        if free < MIN_FREE_BYTES:
            raise RuntimeError(f"Free-space reserve reached after trace: {free} < {MIN_FREE_BYTES}")
    c6 = Path(layout_records["C6"]["path"])
    c8 = Path(layout_records["C8"]["path"])
    paired_hashes = validate_shared_input_pair(c6, c8)
    record = {"density": density, "seed": seed, "layouts": layout_records,
              "paired_input_hashes": paired_hashes["sha256"]}
    trace_manifest.setdefault("traces", []).append(record)
    atomic_json(OUTPUT / "TRACE_MANIFEST.json", trace_manifest)
    return record


def _read_archived_events(trace_dir: Path) -> list:
    source = trace_dir / "shared_detection_trace.jsonl.gz"
    with tempfile.TemporaryDirectory(prefix="vpuft-rsu8-events-") as directory:
        target = Path(directory) / "shared_detection_trace.jsonl"
        with gzip.open(source, "rb") as input_stream, target.open("wb") as output_stream:
            shutil.copyfileobj(input_stream, output_stream, length=1024 * 1024)
        expected = next(x["source_sha256"] for x in json.loads(
            (trace_dir / "TRACE_ARCHIVE_MANIFEST.json").read_text(encoding="utf-8")
        )["archived_files"] if x["source_name"] == "shared_detection_trace.jsonl")
        if sha(target) != expected:
            raise RuntimeError("Decompressed event trace hash mismatch")
        return read_events_jsonl(target)


def _evidence_counts(rows: list[dict], case_id: str) -> dict:
    evidence = [row for row in rows if row["case_id"] == case_id]
    supports = [row for row in evidence if int(row["direction"]) > 0 and int(row["validity"]) == 1]
    opposes = [row for row in evidence if int(row["direction"]) < 0 and int(row["validity"]) == 1]
    def diversity(items, key):
        return len({str(row.get(key, "")) for row in items if row.get(key) not in (None, "")})
    return {
        "supporting_report_count": len(supports), "opposing_report_count": len(opposes),
        "supporting_roots": diversity(supports, "observation_root_id"),
        "supporting_sources": diversity(supports, "source_id"),
        "supporting_cells": diversity(supports, "geographic_cell"),
        "supporting_modalities": diversity(supports, "sensor_modality"),
        "opposing_roots": diversity(opposes, "observation_root_id"),
        "opposing_sources": diversity(opposes, "source_id"),
        "opposing_cells": diversity(opposes, "geographic_cell"),
    }


def execute_architecture_cell(*, base, config, variant_id: str, density: int, seed: int,
                              layout: str, architecture_name: str, trace_record: dict,
                              expected_validators: tuple[str, ...] = ("rsu-1", "rsu-2", "rsu-3", "rsu-4"),
                              expected_rsu_count: int = 6) -> tuple:
    layout_record = trace_record["layouts"][layout]
    trace_dir = Path(layout_record["path"])
    events = _read_archived_events(trace_dir)
    keys = KeyRegistry(config.security.deterministic_master_seed)
    bundle = build_trace_bundle(events, keys, window_seconds=WINDOW)
    cases = bundle.rsu_cases
    if not cases:
        raise RuntimeError(f"No runtime RSU cases in {density}/{seed}/{layout}")
    paired_bundles = {layout: bundle}
    paired_case_open_times = {case.case_id: float(case.opened_at) for case in cases}
    for paired_layout in ("C6", "C8"):
        if paired_layout == layout:
            continue
        paired_events = _read_archived_events(Path(trace_record["layouts"][paired_layout]["path"]))
        paired_bundle = build_trace_bundle(paired_events, keys, window_seconds=WINDOW)
        paired_bundles[paired_layout] = paired_bundle
        for paired_case in paired_bundle.rsu_cases:
            paired_case_open_times[paired_case.case_id] = float(paired_case.opened_at)
    # Use the same union-case random variate for each canonical case across C6/C8.
    # C100 retains the configured Bernoulli probability; only assignment order is paired.
    availability_draws = central_availability_draws(paired_case_open_times, seed)
    if architecture_name == "C100":
        run_config = replace(config, network=replace(config.network, central_backhaul_extra_latency_ms=100.0))
        architecture = CentralizedVPUFT(run_config, keys)
    elif architecture_name == "Distributed":
        run_config = replace(config, network=replace(config.network, central_backhaul_extra_latency_ms=0.0))
        architecture = DistributedRSUExtendedVPUFT(run_config, keys)
    else:
        raise ValueError(architecture_name)
    if run_config.simulation.rsu_count != expected_rsu_count or tuple(run_config.pbft.validators) != expected_validators:
        raise RuntimeError("Architecture membership/replica configuration changed")
    if variant_id.startswith("ablation_"):
        adapter_id = variant_id.removeprefix("ablation_")
        architecture.engine = AblationQualificationAdapter(run_config, adapter_id)
    qualification_records: dict[str, list[dict]] = {}
    restore = None
    if hasattr(architecture.engine, "qualify"):
        from scripts.rsu8_rebaseline_harness import record_first_qualification
        restore = record_first_qualification(architecture.engine, qualification_records)
    started = time.monotonic()
    try:
        if architecture_name == "C100":
            with paired_central_availability(availability_draws, cases, expected_seed=seed + 911):
                result, cpu_seconds, peak_kb = _run_measured(architecture, cases, seed, architecture_name)
        else:
            result, cpu_seconds, peak_kb = _run_measured(architecture, cases, seed, architecture_name)
    finally:
        if restore:
            restore()
    wall_seconds = time.monotonic() - started
    _assert_transport_causality(result, queue_rate_bytes_per_second=run_config.network.queue_rate_bytes_per_second)
    case_by_id = {case.case_id: case for case in cases}
    truth = {case.case_id: bool(case.ground_truth_malicious) for case in cases}
    opened = {case.case_id: float(case.opened_at) for case in cases}
    decisions_by_id = {decision.case_id: decision for decision in result.decisions}
    if len(decisions_by_id) != len(result.decisions) or set(decisions_by_id) != set(case_by_id):
        raise RuntimeError("Architecture did not return exactly one decision per input case")
    raw_metric = decision_metrics(result, truth, opened)
    metric = {
        **raw_metric,
        "variant_id": variant_id, "density": density, "seed": seed, "layout": layout,
        "architecture": architecture_name, "backhaul_ms": run_config.network.central_backhaul_extra_latency_ms,
        "central_availability_crn_policy": "union_case_id_sorted_open_time_case_id_v1",
        "cpu_time_seconds_raw": cpu_seconds, "peak_memory_kb": peak_kb,
        "case_count": len(result.decisions), "runtime_case_count": len(cases),
        "trace_sha256": layout_record["layouts_trace_sha256"] if "layouts_trace_sha256" in layout_record else "",
        "case_window_eligible": raw_metric["TP"] + raw_metric["FP"] + raw_metric["TN"] + raw_metric["FN"],
        "terminal_excluded_windows": raw_metric["excluded_post_revocation_cases"],
        "total_transmission_attempts": raw_metric["messages_total"],
        "p95_e2e_ms": raw_metric["latency_p95_ms"],
        "messages_per_case": raw_metric["messages_total"] / max(1, len(cases)),
        "pdr": raw_metric["packet_delivery_ratio"],
        "p95_ledger_consistency_delay_ms": raw_metric["ledger_consistency_delay_p95_ms"],
        "wall_seconds": wall_seconds,
        "successful_finalizations": sum(bool(x.committed) for x in result.decisions),
        "failed_finalizations": sum(not bool(x.committed) and x.reason != "already_revoked_terminal_state" for x in result.decisions),
        "ledger_consistent": bool(result.ledger_consistent),
        "ledger_blocks": result.ledger_blocks,
        "consensus_attempts": len(result.consensus),
        "consensus_liveness_failures": sum(not x.committed for x in result.consensus),
        "view_change_attempts": sum(x.view_changes for x in result.consensus),
    }
    metric["effective_config_sha256"] = canonical_sha(asdict(run_config))
    common_trace_digest = trace_record["paired_input_hashes"]["generated_messages.csv"]
    metric["paired_message_input_sha256"] = common_trace_digest

    method_b_input = pd.DataFrame([{
        "case_id": d.case_id, "vehicle_id": d.vehicle_id, "seed": seed,
        "architecture": architecture_name,
        "ground_truth_malicious": int(case_by_id[d.case_id].ground_truth_malicious),
        "committed": int(d.committed), "new_state": d.new_state.value,
        "topology": "urban_roundabout", "vehicle_count": density,
        "backhaul_extra_latency_ms": run_config.network.central_backhaul_extra_latency_ms,
    } for d in result.decisions])
    method_b = state_aware_first_revocation_metrics(method_b_input, window_seconds=WINDOW)
    if len(method_b) != 1:
        raise RuntimeError("Method B evaluator did not return one row")
    for key in ("TP", "FP", "TN", "FN"):
        if int(metric[key]) != int(method_b.iloc[0][key]):
            raise RuntimeError(f"Method B reconciliation failed for {key}")
    if int(metric["terminal_excluded_windows"]) != int(method_b.iloc[0]["excluded_post_revocation_windows"]):
        raise RuntimeError("Method B terminal exclusion reconciliation failed")
    for field in ("trust_precision", "malicious_revocation_recall", "false_revocation_rate", "trust_f1", "mcc"):
        source_field = {"trust_precision": "precision", "malicious_revocation_recall": "recall",
                        "false_revocation_rate": "false_revocation_rate", "trust_f1": "f1", "mcc": "mcc"}[field]
        if not math.isclose(float(metric[field]), float(method_b.iloc[0][source_field]), abs_tol=1e-12):
            raise RuntimeError(f"Method B metric reconciliation failed for {field}")

    central_draw_map = {case_id: availability_draws[case_id] for case_id in case_by_id}
    central_map = ({case_id: draw <= float(run_config.central.availability)
                    for case_id, draw in central_draw_map.items()}
                   if architecture_name == "C100" else {})
    decision_rows, availability_rows, evidence_rows = [], [], []
    evidence_by_case: dict[str, list[dict]] = {}
    for row in result.evidence_rows:
        evidence_by_case.setdefault(str(row["case_id"]), []).append(dict(row))
    for decision in result.decisions:
        case = case_by_id[decision.case_id]
        first_q = first_qualification_for_case(qualification_records, decision.case_id)
        is_terminal = decision.reason == "already_revoked_terminal_state"
        q_value = None if first_q is None else bool(first_q["qualified"])
        q_reason = "" if first_q is None else str(first_q["reason"])
        central_available = central_map.get(decision.case_id) if architecture_name == "C100" else None
        category = classify_decision_availability(
            ground_truth_malicious=bool(case.ground_truth_malicious),
            terminal_before_start=is_terminal,
            qe_qualified=q_value,
            architecture=architecture_name,
            reason=decision.reason,
            committed=bool(decision.committed),
            new_state=decision.new_state.value,
            central_available=central_available,
        )
        evidence_counts = _evidence_counts(evidence_by_case.get(decision.case_id, []), decision.case_id)
        decision_rows.append({
            "variant_id": variant_id, "density": density, "seed": seed, "layout": layout,
            "architecture": architecture_name, "case_id": decision.case_id,
            "vehicle_id": decision.vehicle_id, "attack_type": case.attack_type.value,
            "ground_truth_malicious": int(case.ground_truth_malicious),
            "committed": int(decision.committed), "predicted_revoked": int(decision.committed and decision.new_state.value == "revoked"),
            "previous_state": decision.previous_state.value, "new_state": decision.new_state.value,
            "reason": decision.reason, "opened_at": case.opened_at,
            "detected_at": decision.detected_at, "qualified_at": decision.qualified_at,
            "finalized_at": decision.finalized_at, "ledger_available_at": decision.ledger_available_at,
            "qualification_recorded": int(first_q is not None),
            "first_qe_qualified": None if q_value is None else int(q_value),
            "first_qe_reason": q_reason, "decision_availability_category": category,
            "central_server_assignment_available": central_available,
            "central_server_availability_draw": central_draw_map.get(decision.case_id) if architecture_name == "C100" else None,
            "metadata_json": json.dumps(dict(decision.metadata), sort_keys=True, ensure_ascii=False),
            **evidence_counts,
        })

    events_for_roots = [{"message_id": event.message_id,
                         "source_kind": event.source_kind.value,
                         "observation_root_id": event.observation_root_id}
                        for event in bundle.events]
    validate_observation_root_identity(events_for_roots)
    trace_path = trace_dir / "shared_detection_trace.jsonl.gz"
    source_event_hash = next(x["source_sha256"] for x in json.loads(
        (trace_dir / "TRACE_ARCHIVE_MANIFEST.json").read_text(encoding="utf-8")
    )["archived_files"] if x["source_name"] == "shared_detection_trace.jsonl")
    for row in decision_rows:
        row["trace_sha256"] = source_event_hash

    messages_path = trace_dir / "generated_messages.csv.gz"
    mobility_path = trace_dir / "mobility_trace.csv.gz"
    messages = pd.read_csv(messages_path, compression="gzip")
    mobility = pd.read_csv(mobility_path, compression="gzip")
    attack_messages = messages[messages["ground_truth_malicious"].astype(str).str.lower().isin(("true", "1"))]
    emissions = build_base_emission_times(mobility.to_dict("records"), seed=seed)
    observations = [{
        "message_id": event.message_id, "case_id": event.case_id, "seed": event.seed,
        "vehicle_id": event.vehicle_id, "detected_at": event.detected_at,
        "source_kind": event.source_kind.value, "observation_root_id": event.observation_root_id,
    } for event in bundle.events]
    fixed = evaluate_attack_opportunities(
        attack_messages.to_dict("records"), observations, decision_rows, emissions,
        seed=seed, window_seconds=WINDOW,
    )
    opportunity_row = {
        "variant_id": variant_id, "density": density, "seed": seed, "layout": layout,
        "architecture": architecture_name, **fixed,
        "trace_sha256": source_event_hash,
        "attack_opportunity_denominator_sha256": canonical_sha(sorted(str(x) for x in attack_messages["message_id"].tolist())),
    }
    common_truth = build_common_case_universe(
        (event.case_id for paired_bundle in paired_bundles.values() for event in paired_bundle.events),
        attack_messages.to_dict("records"), emissions,
        seed=seed, window_seconds=WINDOW,
    )
    common_case_rows = []
    first_revocations = {}
    for row in decision_rows:
        if row["predicted_revoked"] and row["finalized_at"] is not None:
            vehicle = str(row["vehicle_id"])
            first_revocations[vehicle] = min(float(row["finalized_at"]), first_revocations.get(vehicle, math.inf))
    for case_id, malicious in common_truth.items():
        if case_id in decisions_by_id:
            decision = decisions_by_id[case_id]
            vehicle_id = decision.vehicle_id
            committed, state, reason = int(decision.committed), decision.new_state.value, decision.reason
            opened_at = float(case_by_id[case_id].opened_at)
            finalized_at = decision.finalized_at
        else:
            parts = case_id.rsplit("-w", 1)
            vehicle_id = case_id.split(f"-{seed}-", 1)[1].rsplit("-w", 1)[0]
            opened_at = int(parts[-1]) * WINDOW
            terminal = vehicle_id in first_revocations and first_revocations[vehicle_id] < opened_at
            committed, state = 0, "revoked" if terminal else "unknown_unobserved"
            reason = "already_revoked_terminal_state" if terminal else "no_runtime_case_no_observation"
            finalized_at = None
        common_case_rows.append({
            "variant_id": variant_id, "density": density, "seed": seed, "layout": layout,
            "architecture": architecture_name, "case_id": case_id, "vehicle_id": vehicle_id,
            "ground_truth_malicious": int(malicious), "committed": committed,
            "new_state": state, "reason": reason, "opened_at": opened_at,
            "finalized_at": finalized_at,
            "unobserved_runtime_case": int(case_id not in decisions_by_id),
            "trace_sha256": source_event_hash,
        })
    for case_id, malicious in common_truth.items():
        if not malicious:
            continue
        decision = decisions_by_id.get(case_id)
        if decision is None:
            vehicle_id = case_id.split(f"-{seed}-", 1)[1].rsplit("-w", 1)[0]
            opened_at = int(case_id.rsplit("-w", 1)[1]) * WINDOW
            terminal = vehicle_id in first_revocations and first_revocations[vehicle_id] < opened_at
            category = "already_terminal" if terminal else "qualification_unknown"
            q_value, q_reason = None, "no_runtime_case_no_observation"
            final_reason = "already_revoked_terminal_state" if terminal else "no_runtime_case_no_observation"
            central_available = None
        else:
            vehicle_id = str(decision.vehicle_id)
            terminal = decision.reason == "already_revoked_terminal_state"
            first_q = first_qualification_for_case(qualification_records, case_id)
            q_value = None if first_q is None else bool(first_q["qualified"])
            q_reason = "" if first_q is None else str(first_q["reason"])
            central_available = central_map.get(case_id) if architecture_name == "C100" else None
            category = classify_decision_availability(
                ground_truth_malicious=True, terminal_before_start=terminal,
                qe_qualified=q_value, architecture=architecture_name,
                reason=decision.reason, committed=bool(decision.committed),
                new_state=decision.new_state.value, central_available=central_available,
            )
            final_reason = decision.reason
        availability_rows.append({
            "variant_id": variant_id, "density": density, "seed": seed, "layout": layout,
            "architecture": architecture_name, "case_id": case_id, "vehicle_id": vehicle_id,
            "runtime_case_present": int(decision is not None),
            "terminal_before_start": int(terminal),
            "first_qe_qualified": None if q_value is None else int(q_value),
            "first_qe_reason": q_reason, "category": category,
            "central_server_assignment_available": central_available,
            "final_reason": final_reason,
        })
    qualified_malicious = sum(
        row["first_qe_qualified"] == 1 and row["terminal_before_start"] == 0
        for row in availability_rows if row["variant_id"] == variant_id
        and int(row["density"]) == density and int(row["seed"]) == seed
        and row["layout"] == layout and row["architecture"] == architecture_name
    )
    successful_availability = sum(
        row["category"] == "successful_committed_revocation"
        for row in availability_rows if row["variant_id"] == variant_id
        and int(row["density"]) == density and int(row["seed"]) == seed
        and row["layout"] == layout and row["architecture"] == architecture_name
    )
    metric["decision_availability_qualified_denominator"] = qualified_malicious
    metric["decision_availability_successes"] = successful_availability
    metric["decision_availability_fraction"] = successful_availability / qualified_malicious if qualified_malicious else 0.0
    metric["decision_availability_unknown"] = sum(
        row["category"] == "qualification_unknown"
        for row in availability_rows if row["variant_id"] == variant_id
        and int(row["density"]) == density and int(row["seed"]) == seed
        and row["layout"] == layout and row["architecture"] == architecture_name
    )
    cell_record = {
        "variant_id": variant_id, "density": density, "seed": seed, "layout": layout,
        "architecture": architecture_name, "status": "completed",
        "execution_kind": "new_architecture_replay_on_paired_SUMO_trace",
        "trace_sha256": source_event_hash, "mobility_sha256": trace_record["paired_input_hashes"]["mobility_trace.csv"],
        "messages_sha256": trace_record["paired_input_hashes"]["generated_messages.csv"],
        "ground_truth_sha256": trace_record["paired_input_hashes"]["attack_ground_truth.csv"],
        "effective_config_sha256": canonical_sha(asdict(run_config)),
        "case_count": len(cases), "common_case_count": len(common_case_rows),
        "qualification_calls": sum(len(v) for v in qualification_records.values()),
        "cpu_seconds": cpu_seconds, "wall_seconds": wall_seconds,
        "messages": raw_metric["messages_total"], "bytes": raw_metric["bytes_total"],
        "pdr": raw_metric["packet_delivery_ratio"],
    }
    metric["trace_sha256"] = source_event_hash
    metric["common_case_count"] = len(common_case_rows)
    return metric, decision_rows, opportunity_row, availability_rows, common_case_rows, cell_record, result.evidence_rows


def ensure_context_and_artifacts(raw_root: Path, resume: bool):
    base, context = get_base(raw_root, resume)
    if resume:
        scenario_paths = prepare_scenarios(base, raw_root, True)
    else:
        scenario_paths = prepare_scenarios(base, raw_root, False)
    return base, context, scenario_paths


def main() -> None:
    import re
    parser = argparse.ArgumentParser(description="Prospective matched Scenario 5 C6/C8 dual-architecture study")
    parser.add_argument("--stage", choices=("pilot", "primary_remaining", "sensitivity_pilot",
                        "sensitivity_remaining", "ablation_pilot", "ablation_remaining"))
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--raw-root", type=Path, default=RAW_DEFAULT)
    args = parser.parse_args()
    raw_root = args.raw_root.expanduser().resolve()
    base = load_config(ROOT / BASE_CONFIG)
    validate_plan_inputs(base)
    if args.preflight:
        if git("rev-parse", "--abbrev-ref", "HEAD") != "research/rsu8-dual-architecture-2026-11-20":
            raise RuntimeError("Preflight must execute on the isolated RSU-8 branch")
        if git("status", "--porcelain"):
            raise RuntimeError("Preflight requires committed experiment contract/scripts and clean worktree")
        if raw_root.exists() and any(raw_root.iterdir()):
            raise RuntimeError("Raw output target already contains data")
        cloud_root = os.environ.get("OneDrive")
        if cloud_root and os.path.commonpath([str(raw_root), str(Path(cloud_root).resolve())]).lower() == str(Path(cloud_root).resolve()).lower():
            raise RuntimeError("Raw traces must be outside OneDrive")
        collisions = scan_seed_collisions()
        if collisions:
            raise RuntimeError(f"Fresh seed collision found: {collisions[:10]}")
        frozen_hashes = verify_frozen_hashes()
        for path in (ROOT / "src").rglob("*.py"):
            if path.is_file() and "src/" in str(path.relative_to(ROOT)).replace("\\", "/"):
                pass
        free = shutil.disk_usage(raw_root.anchor).free
        if free < MIN_FREE_BYTES:
            raise RuntimeError(f"Free-space reserve unavailable: {free} < {MIN_FREE_BYTES}")
        old_archive = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "VPUFT-Preservation-2026-11-15/sensitivity_replication_2026-11-16/shared_inputs/traces"
        source_bytes = tree_bytes(old_archive)
        if not source_bytes:
            raise RuntimeError("Could not measure the saved representative trace archive")
        scale_uncompressed = source_bytes * 100 / 12
        conservative_compressed_estimate = scale_uncompressed * 0.30 + 1_000_000_000
        if conservative_compressed_estimate > MAX_OUTPUT_BYTES:
            raise RuntimeError("Conservative projected output exceeds the preregistered 10 GB cap")
        print(json.dumps({
            "preflight": "passed", "branch": git("rev-parse", "--abbrev-ref", "HEAD"),
            "head": git("rev-parse", "HEAD"), "remote_checked": False,
            "frozen_inputs": frozen_hashes, "fresh_seed_collisions": [],
            "sumo": subprocess.check_output([base.sumo.sumo_binary or "sumo", "--version"], text=True, stderr=subprocess.STDOUT).splitlines()[0],
            "free_bytes": free, "minimum_free_bytes": MIN_FREE_BYTES,
            "representative_12_trace_bytes": source_bytes,
            "projected_uncompressed_100_trace_bytes": int(scale_uncompressed),
            "conservative_compressed_total_estimate_bytes": int(conservative_compressed_estimate),
            "stored_output_cap_bytes": MAX_OUTPUT_BYTES, "active_wall_cap_seconds": MAX_ACTIVE_SECONDS,
            "expected_total_architecture_runs": EXPECTED_TOTAL_RUNS,
            "raw_trace_root": str(raw_root), "inside_onedrive": False,
        }, indent=2, ensure_ascii=False))
        return
    if not args.stage:
        parser.error("--stage is required unless --preflight is used")
    if args.stage != "pilot" and not args.resume:
        raise RuntimeError("All stages after the initial pilot require --resume")
    base, context, scenarios = ensure_context_and_artifacts(raw_root, args.resume)
    context_path = OUTPUT / "RUN_CONTEXT.json"
    trace_manifest_path = OUTPUT / "TRACE_MANIFEST.json"
    trace_manifest = json.loads(trace_manifest_path.read_text(encoding="utf-8"))
    manifest_path = OUTPUT / "RUN_MANIFEST.csv"
    metrics_path = OUTPUT / "METRICS_BY_SEED.csv"
    decisions_path = OUTPUT / "CASE_DECISIONS.csv"
    opportunity_path = OUTPUT / "FIXED_OPPORTUNITIES.csv"
    availability_path = OUTPUT / "DECISION_AVAILABILITY.csv"
    common_path = OUTPUT / "COMMON_CASE_UNIVERSE.csv"
    evidence_path = OUTPUT / "CASE_EVIDENCE_DIVERSITY.csv"
    manifest_rows = load_rows(manifest_path)
    metric_rows = load_rows(metrics_path)
    decision_rows = load_rows(decisions_path)
    opportunity_rows = load_rows(opportunity_path)
    availability_rows = load_rows(availability_path)
    common_rows = load_rows(common_path)
    evidence_rows = load_rows(evidence_path)
    cell_specs = build_stage_cells(args.stage)
    completed = {
        (str(row.get("variant_id")), int(float(row.get("density", 0))), int(float(row.get("seed", 0))),
         str(row.get("layout")), str(row.get("architecture")))
        for row in manifest_rows if str(row.get("status")) == "completed"
    }
    stage_started = time.monotonic()
    prior_status_path = OUTPUT / "RUN_STATUS.json"
    prior_status = json.loads(prior_status_path.read_text(encoding="utf-8")) if prior_status_path.exists() else {}
    prior_active = float(prior_status.get("accumulated_active_seconds", 0.0))
    previous_started = prior_status.get("current_start_epoch")
    if args.resume and previous_started is not None and prior_status.get("status") == "running":
        prior_active += max(0.0, time.time() - float(previous_started))
    run_started_epoch = time.time()
    atomic_json(prior_status_path, {
        "status": "running", "stage": args.stage, "completed_cells": len(completed),
        "expected_stage_cells": len(cell_specs), "accumulated_active_seconds": prior_active,
        "current_start_epoch": run_started_epoch, "output_bytes": tree_bytes(raw_root) + tree_bytes(OUTPUT),
    })

    def checkpoint(status: str, failure: str = ""):
        active = prior_active + (time.time() - run_started_epoch)
        atomic_json(prior_status_path, {
            "status": status, "stage": args.stage, "completed_cells": len(completed),
            "expected_stage_cells": len(cell_specs), "completed_architecture_runs": len(completed),
            "accumulated_active_seconds": active, "current_start_epoch": run_started_epoch,
            "stage_wall_seconds": time.monotonic() - stage_started,
            "output_bytes": tree_bytes(raw_root) + tree_bytes(OUTPUT), "failure": failure,
        })
        if active > MAX_ACTIVE_SECONDS:
            raise TimeoutError("Total six-hour active wall-time cap reached")
        if tree_bytes(raw_root) + tree_bytes(OUTPUT) > MAX_OUTPUT_BYTES:
            raise RuntimeError("Total 10 GB new-output cap reached")
        free = shutil.disk_usage(raw_root.anchor).free
        if free < MIN_FREE_BYTES:
            raise RuntimeError(f"20 GB free-space reserve reached: {free}")

    try:
        # Generate traces only as part of the primary stages; later factors reuse C8 traces.
        if args.stage in {"pilot", "primary_remaining"}:
            pairs = sorted({(int(cell["density"]), int(cell["seed"])) for cell in cell_specs})
            for density, seed in pairs:
                if not any(int(row["density"]) == density and int(row["seed"]) == seed
                           for row in trace_manifest.get("traces", [])):
                    generate_trace_pair(base, raw_root, scenarios, density, seed, trace_manifest)
                    # Pair the observation roots for all message IDs common to both layouts.
                    rec = next(x for x in trace_manifest["traces"] if int(x["density"]) == density and int(x["seed"]) == seed)
                    event_maps = {}
                    for layout in ("C6", "C8"):
                        tdir = Path(rec["layouts"][layout]["path"])
                        evs = _read_archived_events(tdir)
                        event_maps[layout] = validate_observation_root_identity({
                            "message_id": event.message_id, "source_kind": event.source_kind.value,
                            "observation_root_id": event.observation_root_id,
                        } for event in evs)
                    shared_ids = set(event_maps["C6"]) & set(event_maps["C8"])
                    if any(event_maps["C6"][mid] != event_maps["C8"][mid] for mid in shared_ids):
                        raise RuntimeError("C6/C8 changed original observation_root_id for a shared message")
                checkpoint("running")
        else:
            required_pairs = {(d, s) for d in (20, 100) for s in (710001, 710002, 710003, 710004)}
            indexed = {(int(r["density"]), int(r["seed"])) for r in trace_manifest.get("traces", [])}
            if not required_pairs.issubset(indexed):
                raise RuntimeError(f"Sensitivity/ablation requires completed primary C8 trace pairs: {sorted(required_pairs-indexed)}")
            for row in trace_manifest.get("traces", []):
                if (int(row["density"]), int(row["seed"])) in required_pairs and not all(
                    _trace_archive_ok(r) for r in row["layouts"].values()
                ):
                    raise RuntimeError("Required primary trace archive failed verification")

        # Pair preflight: all requested inputs have frozen hashes before architecture evaluation.
        trace_index = {(int(r["density"]), int(r["seed"])): r for r in trace_manifest.get("traces", [])}
        variant_records = effective_variants(base)
        for spec in cell_specs:
            key = (spec["variant_id"], int(spec["density"]), int(spec["seed"]), spec["layout"], spec["architecture"])
            if key in completed:
                continue
            if prior_active + time.monotonic() - stage_started >= MAX_ACTIVE_SECONDS:
                raise TimeoutError("Six-hour cap reached before next architecture cell")
            trace_record = trace_index[(int(spec["density"]), int(spec["seed"]))]
            layout_record = trace_record["layouts"][spec["layout"]]
            variant = variant_records[spec["variant_id"]]
            run_config = variant["config"]
            attempt = 1 + max([int(float(row.get("attempt", 0))) for row in manifest_rows
                              if (row.get("variant_id"), int(float(row.get("density", 0))),
                                  int(float(row.get("seed", 0))), row.get("layout"), row.get("architecture")) == key], default=0)
            try:
                values = execute_architecture_cell(
                    base=base, config=run_config, variant_id=spec["variant_id"],
                    density=int(spec["density"]), seed=int(spec["seed"]),
                    layout=spec["layout"], architecture_name=spec["architecture"],
                    trace_record=trace_record,
                )
                metric, local_decisions, opportunity, local_availability, local_common, cell_record, evidence = values
                metric["attempt"] = attempt
                for row in local_decisions + local_availability + local_common:
                    row["attempt"] = attempt
                opportunity["attempt"] = attempt
                cell_record["attempt"] = attempt
                for row in evidence:
                    evidence_rows.append({
                        "variant_id": spec["variant_id"], "density": int(spec["density"]),
                        "seed": int(spec["seed"]), "layout": spec["layout"],
                        "architecture": spec["architecture"], "attempt": attempt, **row,
                    })
                metric_rows.append(metric)
                decision_rows.extend(local_decisions)
                opportunity_rows.append(opportunity)
                availability_rows.extend(local_availability)
                common_rows.extend(local_common)
                manifest_rows.append(cell_record)
                completed.add(key)
            except Exception as exc:
                manifest_rows.append({**spec, "attempt": attempt, "status": "failed",
                                      "failure": repr(exc), "trace_sha256": layout_record.get("archived_files", [{}])[0].get("source_sha256", "")})
                save_rows(manifest_path, manifest_rows)
                checkpoint("failed", repr(exc))
                raise
            save_rows(metrics_path, metric_rows)
            save_rows(decisions_path, decision_rows)
            save_rows(opportunity_path, opportunity_rows)
            save_rows(availability_path, availability_rows)
            save_rows(common_path, common_rows)
            save_rows(evidence_path, evidence_rows)
            save_rows(manifest_path, manifest_rows)
            checkpoint("running")
    except Exception as exc:
        checkpoint("paused_or_failed", repr(exc))
        raise
    checkpoint("stage_completed")
    print(json.dumps({
        "status": "stage_completed", "stage": args.stage, "newly_completed": len(completed),
        "stage_cells": len(cell_specs), "accumulated_active_seconds": prior_active + time.monotonic() - stage_started,
        "stored_output_bytes": tree_bytes(raw_root) + tree_bytes(OUTPUT),
        "raw_root": str(raw_root),
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
