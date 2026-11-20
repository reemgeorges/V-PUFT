from __future__ import annotations

import hashlib
import gzip
import json
import random
import shutil
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Iterable, Mapping


EXPECTED_VALIDATORS = ("rsu-1", "rsu-2", "rsu-3", "rsu-4")
WITNESS_RSU_IDS = tuple(f"rsu-{i}" for i in range(1, 7))
EXTRA_RSU_COORDINATES = {"rsu-7": (-500.0, 150.0), "rsu-8": (500.0, -150.0)}
PAIR_FILES = ("mobility_trace.csv", "generated_messages.csv", "attack_ground_truth.csv")
PILOT_PAIRS = {(density, seed) for density in (20, 100) for seed in (710001, 710002)}


def build_stage_cells(stage: str) -> list[dict]:
    """Return the preregistered cell keys for one resumable stage."""
    all_primary_pairs = {(density, seed) for density in (20, 40, 60, 80, 100)
                         for seed in range(710001, 710011)}
    factor_variants = (
        "freshness_12s", "freshness_30s", "position_sources_1",
        "position_sources_3", "pdr_0.95", "pdr_1.00",
    )
    ablation_variants = ("ablation_A_report_mass", "ablation_C_no_diversity_gates")
    if stage == "pilot":
        pairs, variants, layouts = PILOT_PAIRS, ("baseline",), ("C6", "C8")
    elif stage == "primary_remaining":
        pairs, variants, layouts = all_primary_pairs - PILOT_PAIRS, ("baseline",), ("C6", "C8")
    elif stage in {"sensitivity_pilot", "sensitivity_remaining"}:
        pilot = stage == "sensitivity_pilot"
        seeds = (710001, 710002) if pilot else (710003, 710004)
        pairs = {(density, seed) for density in (20, 100) for seed in seeds}
        variants, layouts = factor_variants, ("C8",)
    elif stage in {"ablation_pilot", "ablation_remaining"}:
        pilot = stage == "ablation_pilot"
        seeds = (710001, 710002) if pilot else (710003, 710004)
        pairs = {(density, seed) for density in (20, 100) for seed in seeds}
        variants, layouts = ablation_variants, ("C8",)
    else:
        raise ValueError(f"Unknown RSU-8 rebaseline stage: {stage}")
    rows = [
        {"variant_id": variant, "density": density, "seed": seed,
         "layout": layout, "architecture": architecture}
        for density, seed in sorted(pairs)
        for variant in variants
        for layout in layouts
        for architecture in ("C100", "Distributed")
    ]
    return rows


def build_sensitivity_configs(base):
    """Create only the six preregistered one-factor C8 sensitivity configs."""
    from dataclasses import replace

    variants = {}
    for seconds in (12.0, 30.0):
        policies = {name: replace(policy, freshness_window_seconds=seconds)
                    for name, policy in base.policies.items()}
        variants[f"freshness_{int(seconds)}s"] = replace(base, policies=policies)
    for sources in (1, 3):
        policies = dict(base.policies)
        policies["position_offset"] = replace(
            policies["position_offset"], required_sources=sources
        )
        variants[f"position_sources_{sources}"] = replace(base, policies=policies)
    for pdr in (0.95, 1.0):
        variants[f"pdr_{pdr:.2f}"] = replace(
            base, network=replace(base.network, packet_delivery_ratio=pdr)
        )
    return variants


def gzip_verify_file(path: str | Path, *, remove_source: bool = True) -> dict:
    """Archive a newly generated trace file losslessly, refusing overwrites."""
    source = Path(path)
    archive = Path(str(source) + ".gz")
    if not source.is_file():
        raise FileNotFoundError(source)
    if archive.exists():
        raise FileExistsError(archive)
    source_hash = hashlib.sha256()
    source_bytes = 0
    with source.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            source_hash.update(block)
            source_bytes += len(block)
    source_digest = source_hash.hexdigest()
    archive_hash = hashlib.sha256()
    try:
        with source.open("rb") as input_stream, archive.open("xb") as output_stream:
            with gzip.GzipFile(filename="", mode="wb", fileobj=output_stream, compresslevel=6, mtime=0) as gz:
                shutil.copyfileobj(input_stream, gz, length=1024 * 1024)
            output_stream.flush()
        with archive.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                archive_hash.update(block)
        restored_hash = hashlib.sha256()
        with gzip.open(archive, "rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                restored_hash.update(block)
        if restored_hash.hexdigest() != source_digest:
            raise ValueError(f"Lossless archive verification failed for {source}")
    except Exception:
        archive.unlink(missing_ok=True)
        raise
    if remove_source:
        source.unlink()
    return {
        "source_path": str(source.resolve()),
        "archive_path": str(archive.resolve()),
        "source_sha256": source_digest,
        "archive_sha256": archive_hash.hexdigest(),
        "source_bytes": source_bytes,
        "archive_bytes": archive.stat().st_size,
        "compression_verified": True,
        "source_removed_after_verification": bool(remove_source),
    }


def planned_run_counts() -> dict[str, int]:
    primary_traces = 5 * 10 * 2
    primary_architectures = primary_traces * 2
    sensitivity_cells = 7 * 8 * 2
    sensitivity_new = (7 - 1) * 8 * 2
    ablation_cells = 3 * 8 * 2
    ablation_new = (3 - 1) * 8 * 2
    return {
        "primary_architecture_cells": primary_architectures,
        "primary_trace_cells": primary_traces,
        "sensitivity_architecture_cells": sensitivity_cells,
        "sensitivity_new_architecture_runs": sensitivity_new,
        "ablation_architecture_cells": ablation_cells,
        "ablation_new_architecture_runs": ablation_new,
        "total_architecture_runs": primary_architectures + sensitivity_new + ablation_new,
    }


def central_availability_by_case(cases: Iterable, seed: int, availability: float) -> dict[str, bool]:
    """Apply a seeded Bernoulli draw map to the supplied cases."""
    opened = {case.case_id: float(case.opened_at) for case in cases}
    draws = central_availability_draws(opened, seed)
    return {case_id: value <= float(availability) for case_id, value in draws.items()}


def central_availability_draws(case_open_times: Mapping[str, float], seed: int) -> dict[str, float]:
    """Build the common sequential seeded draws keyed by canonical case identity."""
    rng = random.Random(int(seed) + 911)
    ordered = sorted(case_open_times.items(), key=lambda item: (float(item[1]), str(item[0])))
    return {str(case_id): rng.random() for case_id, _opened_at in ordered}


@contextmanager
def paired_central_availability(draws: Mapping[str, float], cases: Iterable,
                                *, expected_seed: int):
    """Supply identical union-case Bernoulli draws to the existing C100 run path.

    The production architecture still applies its configured availability
    threshold. Only the random variate assigned to a case is paired by case ID
    across C6/C8; the probability and failure rule are unchanged.
    """
    import vpuft.architectures.centralized as centralized

    ordered = sorted(cases, key=lambda case: (case.opened_at, case.case_id))
    values = [float(draws[case.case_id]) for case in ordered]
    instances = []

    class _DrawSequence:
        def __init__(self, seed):
            if int(seed) != int(expected_seed):
                raise ValueError(f"Unexpected C100 random seed: {seed}")
            self._values = tuple(values)
            self._index = 0
            instances.append(self)

        def random(self):
            if self._index >= len(self._values):
                raise RuntimeError("C100 requested more availability draws than planned")
            value = self._values[self._index]
            self._index += 1
            return value

    previous = centralized.random
    random_proxy = SimpleNamespace(Random=_DrawSequence)
    centralized.random = random_proxy
    try:
        yield
        if len(instances) != 1:
            raise RuntimeError(f"C100 created {len(instances)} availability streams; expected exactly one")
        if instances[0]._index != len(values):
            raise RuntimeError("C100 consumed fewer availability draws than planned")
    finally:
        centralized.random = previous


def first_qualification_for_case(records: Mapping[str, list[dict]], case_id: str) -> dict | None:
    """Return the earliest actually recorded engine result; do not infer from a decision."""
    attempts = records.get(case_id, [])
    return min(attempts, key=lambda row: float(row["time"])) if attempts else None


def build_common_case_universe(
    observed_case_ids: Iterable[str],
    attack_rows: Iterable[Mapping],
    emission_times: Mapping[str, float],
    *,
    seed: int,
    window_seconds: float = 15.0,
    namespace: str = "urban_roundabout",
) -> dict[str, bool]:
    """Build a post-hoc union case-window universe without runtime label use.

    Every attack-message opportunity contributes its canonical emission window,
    including windows with zero observations in either layout. Runtime case
    construction and qualification never receive this truth mapping.
    """
    from scripts.sensitivity_opportunities import emission_time_for_message, opportunity_case_id

    result = {str(case_id): False for case_id in observed_case_ids}
    for row in attack_rows:
        if str(row.get("ground_truth_malicious", "")).strip().lower() not in {"1", "true", "yes"}:
            continue
        message_id = str(row.get("message_id", ""))
        emission = emission_time_for_message(row, emission_times)
        case_id = opportunity_case_id(
            seed, str(row["sender_vehicle_id"]), emission,
            window_seconds=window_seconds, namespace=namespace,
        )
        result[case_id] = True
    return dict(sorted(result.items()))


def validate_pbft_profile(config) -> int:
    validators = tuple(config.pbft.validators)
    if validators != EXPECTED_VALIDATORS:
        raise ValueError(f"Unexpected validator membership: {validators}")
    if int(config.pbft.max_byzantine) != 1:
        raise ValueError("V4 research profile requires f=1")
    if int(config.simulation.rsu_count) != 6:
        raise ValueError("simulation.rsu_count must stay 6 so RSU-7/8 are not architecture nodes")
    n = len(validators)
    f = int(config.pbft.max_byzantine)
    quorum = 2 * f + 1
    if n < 3 * f + 1 or quorum > n:
        raise ValueError("Invalid V4 quorum configuration")
    return quorum


def validate_sensor_layouts(c6: list[Mapping], c8: list[Mapping]) -> tuple[str, str]:
    if len(c6) != 6 or len(c8) != 8:
        raise ValueError("C6/C8 layout must contain exactly six/eight sensing RSUs")
    ids6 = [str(row["id"]) for row in c6]
    ids8 = [str(row["id"]) for row in c8]
    if ids6 != list(WITNESS_RSU_IDS):
        raise ValueError(f"C6 must preserve ordered RSU-1..6: {ids6}")
    if ids8[:6] != ids6 or len(set(ids8)) != 8:
        raise ValueError(f"C8 must preserve C6 and append two unique RSUs: {ids8}")
    for i in range(6):
        for key in ("x", "y", "domain", "reliability"):
            if key in c6[i] and key in c8[i] and c6[i][key] != c8[i][key]:
                raise ValueError(f"C8 changed existing RSU-{i+1} {key}")
    extras = ids8[6:]
    if extras != ["rsu-7", "rsu-8"]:
        raise ValueError(f"C8 must append only RSU-7/8, got {extras}")
    for node in c8[6:]:
        expected = EXTRA_RSU_COORDINATES[node["id"]]
        actual = (float(node["x"]), float(node["y"]))
        if actual != expected:
            raise ValueError(f"Unexpected coordinate for {node['id']}: {actual}")
    return tuple(extras)


def select_witness_pool(rsus: Iterable):
    by_id = {}
    for rsu in rsus:
        node_id = str(rsu.rsu_id)
        if node_id in by_id:
            raise ValueError(f"Duplicate witness-pool RSU: {node_id}")
        if node_id in WITNESS_RSU_IDS:
            by_id[node_id] = rsu
    missing = [node_id for node_id in WITNESS_RSU_IDS if node_id not in by_id]
    if missing:
        raise ValueError(f"Missing original six RSUs from witness pool: {missing}")
    return [by_id[node_id] for node_id in WITNESS_RSU_IDS]


@contextmanager
def fixed_witness_routing():
    """Temporarily constrain runner witness-to-RSU assignment to RSU-1..6."""
    from vpuft.sumo import runner as sumo_runner
    from vpuft.sumo.detector import nearest_rsu as original_nearest

    old = sumo_runner.nearest_rsu

    def constrained(x: float, y: float, rsus: Iterable):
        return original_nearest(x, y, select_witness_pool(rsus))

    sumo_runner.nearest_rsu = constrained
    try:
        yield
    finally:
        sumo_runner.nearest_rsu = old


def validate_shared_input_pair(c6_dir: str | Path, c8_dir: str | Path) -> dict:
    left, right = Path(c6_dir), Path(c8_dir)
    hashes = {}

    def content_hash(path: Path) -> str:
        digest = hashlib.sha256()
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()

    for name in PAIR_FILES:
        p6 = left / name
        p8 = right / name
        if not p6.is_file() and (left / f"{name}.gz").is_file():
            p6 = left / f"{name}.gz"
        if not p8.is_file() and (right / f"{name}.gz").is_file():
            p8 = right / f"{name}.gz"
        if not p6.is_file() or not p8.is_file():
            raise ValueError(f"Missing paired input file: {name}")
        h6 = content_hash(p6)
        h8 = content_hash(p8)
        if h6 != h8:
            raise ValueError(f"Paired C6/C8 input mismatch for {name}: {h6} != {h8}")
        hashes[name] = h6
    return {"matched": True, "sha256": hashes}


def validate_observation_root_identity(rows: Iterable[Mapping]) -> dict[str, str]:
    roots: dict[str, str] = {}
    for row in rows:
        if str(row.get("source_kind", "")).lower() != "rsu":
            continue
        message_id = str(row.get("message_id", ""))
        root_id = str(row.get("observation_root_id", ""))
        if not message_id or not root_id:
            raise ValueError("RSU observation is missing message/root identity")
        previous = roots.setdefault(message_id, root_id)
        if previous != root_id:
            raise ValueError(
                f"Correlated RSU copies of {message_id} changed root identity; root inflation risk"
            )
    return roots


def classify_decision_availability(
    *,
    ground_truth_malicious: bool,
    terminal_before_start: bool = False,
    qe_qualified: bool | None = None,
    architecture: str = "Distributed",
    reason: str = "",
    committed: bool = False,
    new_state: str = "quarantined",
    central_available: bool | None = None,
) -> str:
    if not ground_truth_malicious:
        return "not_in_denominator"
    if terminal_before_start:
        return "already_terminal"
    if qe_qualified is None:
        return "qualification_unknown"
    if not qe_qualified:
        return "insufficient_evidence"
    if committed and str(new_state).lower() == "revoked":
        return "successful_committed_revocation"
    if architecture == "C100" and reason == "central_server_unavailable":
        if central_available is False:
            return "central_server_unavailability"
        if central_available is None:
            return "availability_unknown"
        return "other_modeled_completion_failure"
    if architecture == "Distributed":
        return "consensus_or_requalification_failure"
    return "other_modeled_completion_failure"


def record_first_qualification(engine, sink: dict[str, list[dict]]):
    """Install behavior-preserving qualification recording; return restore closure."""
    original = engine.qualify

    def wrapped(case, now):
        result = original(case, now)
        sink.setdefault(case.case_id, []).append({
            "time": float(now),
            "qualified": bool(result.qualified),
            "reason": str(result.reason),
            "decision_margin": float(result.decision_margin),
            "result": result,
        })
        return result

    engine.qualify = wrapped
    return lambda: setattr(engine, "qualify", original)
