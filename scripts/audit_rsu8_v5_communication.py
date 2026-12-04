"""Bounded, paired C8 replay for V4/V5 communication attribution.

Each variant runs in a child process with a parent-enforced timeout. Historical
traces and Phase 1 outputs are read only.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections import defaultdict
from dataclasses import asdict, replace
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import pandas as pd

from scripts.rsu8_rebaseline_harness import (
    classify_decision_availability, first_qualification_for_case, record_first_qualification,
)
from scripts.run_rsu8_rebaseline import _read_archived_events, _trace_archive_ok, atomic_json, canonical_sha, sha
from scripts.run_rsu8_v5_rebaseline import build_v5_baseline
from scripts.sensitivity_opportunities import (
    build_base_emission_times, emission_time_for_message, evaluate_attack_opportunities, opportunity_case_id,
)
from vpuft.architectures import DistributedRSUExtendedVPUFT
from vpuft.crypto import KeyRegistry
from vpuft.metrics import decision_metrics
from vpuft.trace import build_trace_bundle

VARIANTS = ("v4_reference", "v5_without_availability", "v5_full_availability")
DEFAULT_OUTPUT = ROOT / "results/rsu8_v5_rebaseline/phase2_communication_audit"
DEFAULT_CASES = 8
DEFAULT_TIMEOUT_SECONDS = 300


def build_variant_config(base, variant: str):
    if variant not in VARIANTS:
        raise ValueError(f"Unknown communication audit variant: {variant}")
    if variant == "v4_reference":
        validators = ("rsu-1", "rsu-2", "rsu-3", "rsu-4")
        sensing_only = ("rsu-5", "rsu-6", "rsu-7", "rsu-8")
        quorum = 3
        epoch = "rsu8-v4-audit-fixed-epoch-v1"
    else:
        validators = base.pbft.validators
        sensing_only = base.distributed_extension.sensing_only_rsu_ids
        quorum = 4
        epoch = base.pbft.membership_epoch
    config = replace(
        base,
        pbft=replace(base.pbft, validators=validators, quorum_size=quorum, membership_epoch=epoch),
        distributed_extension=replace(
            base.distributed_extension,
            coordinator_pool=validators,
            membership_epoch=epoch,
            sensing_only_rsu_ids=sensing_only,
            evidence_availability_enabled=(variant == "v5_full_availability"),
        ),
    )
    config.validate()
    return config


def select_bounded_cases(cases, count: int):
    if count < 2:
        raise ValueError("The paired audit needs at least two cases")
    selected = sorted(cases, key=lambda case: (float(case.opened_at), str(case.case_id)))[:count]
    if len(selected) != count or not any(c.ground_truth_malicious for c in selected) or not any(
        not c.ground_truth_malicious for c in selected
    ):
        raise ValueError("Selected cases must include malicious and benign truth")
    return selected


def audit_messages(messages, *, original_evidence_items: int, case_count: int) -> dict:
    if original_evidence_items <= 0 or case_count <= 0:
        raise ValueError("Message audit denominators must be positive")
    by_type = defaultdict(lambda: {"attempts": 0, "bytes": 0, "retry_attempts": 0})
    for message in messages:
        record = by_type[str(message.message_type)]
        record["attempts"] += 1
        record["bytes"] += int(message.size_bytes)
        record["retry_attempts"] += int(message.retransmission > 0)
    total = sum(row["attempts"] for row in by_type.values())
    transmitted_bytes = sum(row["bytes"] for row in by_type.values())
    retries = sum(row["retry_attempts"] for row in by_type.values())
    return {
        "total_attempts": total,
        "total_bytes": transmitted_bytes,
        "retry_attempts": retries,
        "messages_per_case": total / case_count,
        "messages_per_original_evidence_item": total / original_evidence_items,
        "bytes_per_original_evidence_item": transmitted_bytes / original_evidence_items,
        "per_type": dict(sorted(by_type.items())),
    }


def decision_differences(left: list[dict], right: list[dict]) -> list[dict]:
    left_by_id = {row["case_id"]: row for row in left}
    right_by_id = {row["case_id"]: row for row in right}
    if len(left_by_id) != len(left) or len(right_by_id) != len(right) or left_by_id.keys() != right_by_id.keys():
        raise RuntimeError("Paired decision identities differ or contain duplicates")
    fields = ("committed", "new_state")
    return [
        {"case_id": case_id,
         "left": {field: left_by_id[case_id][field] for field in fields},
         "right": {field: right_by_id[case_id][field] for field in fields}}
        for case_id in sorted(left_by_id)
        if any(left_by_id[case_id][field] != right_by_id[case_id][field] for field in fields)
    ]


def load_selected(manifest_path: Path, count: int):
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    match = [row for row in manifest["traces"] if int(row["density"]) == 20 and int(row["seed"]) == 710001]
    if len(match) != 1 or not _trace_archive_ok(match[0]["layouts"]["C8"]):
        raise RuntimeError("Frozen density-20 C8 trace archive failed verification")
    directory = Path(match[0]["layouts"]["C8"]["path"])
    base = build_v5_baseline()
    events = _read_archived_events(directory)
    bundle = build_trace_bundle(events, KeyRegistry(base.security.deterministic_master_seed),
                                window_seconds=base.detector.case_window_seconds)
    cases = select_bounded_cases(bundle.rsu_cases, count)
    return base, directory, bundle, cases


def _fixed_opportunities(directory: Path, bundle, cases, result, seed: int) -> dict:
    selected_ids = {case.case_id for case in cases}
    messages = pd.read_csv(directory / "generated_messages.csv.gz", compression="gzip")
    mobility = pd.read_csv(directory / "mobility_trace.csv.gz", compression="gzip")
    emissions = build_base_emission_times(mobility.to_dict("records"), seed=seed)
    attacks = messages[messages["ground_truth_malicious"].astype(str).str.lower().isin(("true", "1"))]
    attack_rows = [row for row in attacks.to_dict("records") if opportunity_case_id(
        seed, str(row["sender_vehicle_id"]), emission_time_for_message(row, emissions)
    ) in selected_ids]
    attack_ids = {str(row["message_id"]) for row in attack_rows}
    observations = [
        {"message_id": event.message_id, "case_id": event.case_id,
         "seed": event.seed, "vehicle_id": event.vehicle_id,
         "detected_at": event.detected_at, "source_kind": event.source_kind.value,
         "observation_root_id": event.observation_root_id}
        for event in bundle.events if event.case_id in selected_ids and event.message_id in attack_ids
    ]
    decisions = [
        {"case_id": decision.case_id, "vehicle_id": decision.vehicle_id,
         "committed": int(decision.committed), "new_state": decision.new_state.value,
         "finalized_at": decision.finalized_at}
        for decision in result.decisions
    ]
    return evaluate_attack_opportunities(attack_rows, observations, decisions, emissions, seed=seed)


def run_worker(manifest_path: Path, variant: str, count: int) -> dict:
    base, directory, bundle, cases = load_selected(manifest_path, count)
    config = build_variant_config(base, variant)
    keys = KeyRegistry(config.security.deterministic_master_seed)
    architecture = DistributedRSUExtendedVPUFT(config, keys)
    qualification_records = {}
    restore = record_first_qualification(architecture.engine, qualification_records)
    utc_start = datetime.now(timezone.utc).isoformat()
    perf_start, mono_start, epoch_start = time.perf_counter_ns(), time.monotonic_ns(), time.time_ns()
    try:
        result = architecture.run(cases, 710001)
    finally:
        restore()
    perf_seconds = (time.perf_counter_ns() - perf_start) / 1e9
    mono_seconds = (time.monotonic_ns() - mono_start) / 1e9
    epoch_seconds = (time.time_ns() - epoch_start) / 1e9
    truth = {case.case_id: bool(case.ground_truth_malicious) for case in cases}
    opened = {case.case_id: float(case.opened_at) for case in cases}
    metrics = decision_metrics(result, truth, opened)
    item_count = sum(len(case.attestations) for case in cases)
    availability = []
    for decision in result.decisions:
        case = next(case for case in cases if case.case_id == decision.case_id)
        first = first_qualification_for_case(qualification_records, case.case_id)
        availability.append(classify_decision_availability(
            ground_truth_malicious=bool(case.ground_truth_malicious),
            terminal_before_start=decision.reason == "already_revoked_terminal_state",
            qe_qualified=None if first is None else bool(first["qualified"]),
            architecture="Distributed", reason=decision.reason,
            committed=bool(decision.committed), new_state=decision.new_state.value,
        ))
    qualified = sum(category in {"successful_committed_revocation", "consensus_or_requalification_failure"}
                    for category in availability)
    successful = availability.count("successful_committed_revocation")
    fixed = _fixed_opportunities(directory, bundle, cases, result, 710001)
    return {
        "variant": variant,
        "security_profile": "signed_evidence_availability" if config.distributed_extension.evidence_availability_enabled
                            else "no_evidence_availability_reconciliation",
        "config_sha256": canonical_sha(asdict(config)),
        "case_ids": [case.case_id for case in cases],
        "case_count": len(cases),
        "original_evidence_items": item_count,
        "message_audit": audit_messages(result.messages, original_evidence_items=item_count, case_count=len(cases)),
        "metrics": {key: metrics[key] for key in (
            "TP", "FP", "TN", "FN", "malicious_revocation_recall", "latency_p95_ms",
            "ledger_consistency_delay_p95_ms", "packet_delivery_ratio", "ledger_blocks",
            "ledger_consistent", "consensus_liveness_failures", "safety_violations",
        )},
        "fixed_opportunities": fixed,
        "decision_availability": {"qualified": qualified, "successful": successful,
                                  "fraction": successful / qualified if qualified else None,
                                  "categories": dict(sorted((x, availability.count(x)) for x in set(availability)))},
        "decisions": [{"case_id": decision.case_id, "committed": bool(decision.committed),
                       "new_state": decision.new_state.value, "reason": decision.reason}
                      for decision in result.decisions],
        "consensus": [{"case_id": outcome.case_id, "committed": bool(outcome.committed),
                       "prepare_votes": outcome.prepare_votes, "commit_votes": outcome.commit_votes,
                       "view": outcome.view, "reason": outcome.reason}
                      for outcome in result.consensus],
        "extension_metrics": dict(result.extension_metrics),
        "host_timing": {"utc_started": utc_start, "utc_finished": datetime.now(timezone.utc).isoformat(),
                        "perf_counter_seconds": perf_seconds, "monotonic_seconds": mono_seconds,
                        "utc_epoch_seconds": epoch_seconds,
                        "architecture_perf_counter_seconds": result.runtime_seconds,
                        "clocks_agree": max(perf_seconds, mono_seconds, epoch_seconds) -
                                        min(perf_seconds, mono_seconds, epoch_seconds) <=
                                        max(1.0, 0.05 * max(perf_seconds, mono_seconds, epoch_seconds))},
    }


def run_parent(manifest_path: Path, output: Path, *, count: int, timeout: int) -> dict:
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite audit output: {output}")
    base, directory, _bundle, cases = load_selected(manifest_path, count)
    output.mkdir(parents=True)
    context = {"status": "running", "trace_manifest_sha256": sha(manifest_path),
               "archive_path": str(directory), "trace_sha256": next(
                   item["source_sha256"] for item in json.loads(
                       (directory / "TRACE_ARCHIVE_MANIFEST.json").read_text(encoding="utf-8")
                   )["archived_files"] if item["source_name"] == "shared_detection_trace.jsonl"),
               "base_config_sha256": canonical_sha(asdict(base)),
               "selected_case_ids": [case.case_id for case in cases],
               "case_count": count, "timeout_seconds_per_variant": timeout,
               "completed_variants": []}
    atomic_json(output / "RUN_CONTEXT.json", context)
    variant_records = {}
    try:
        for variant in VARIANTS:
            started = time.perf_counter_ns()
            command = [sys.executable, "-m", "scripts.audit_rsu8_v5_communication", "--worker",
                       "--trace-manifest", str(manifest_path), "--variant", variant,
                       "--cases", str(count)]
            completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                                       timeout=timeout, check=True)
            record = json.loads(completed.stdout)
            if record["case_ids"] != context["selected_case_ids"]:
                raise RuntimeError("Paired case identity changed across variants")
            record["parent_perf_counter_seconds"] = (time.perf_counter_ns() - started) / 1e9
            atomic_json(output / f"{variant}.json", record)
            variant_records[variant] = record
            context["completed_variants"].append(variant)
            atomic_json(output / "RUN_CONTEXT.json", context)
        atomic_json(output / "DECISION_COMPARISON.json", {
            "v4_vs_v5_without_availability": decision_differences(
                variant_records["v4_reference"]["decisions"],
                variant_records["v5_without_availability"]["decisions"],
            ),
            "v5_without_vs_full_availability": decision_differences(
                variant_records["v5_without_availability"]["decisions"],
                variant_records["v5_full_availability"]["decisions"],
            ),
        })
    except Exception as exc:
        context.update(status="failed", failure=repr(exc))
        atomic_json(output / "RUN_CONTEXT.json", context)
        raise
    context["status"] = "completed"
    atomic_json(output / "RUN_CONTEXT.json", context)
    return context


def main() -> None:
    parser = argparse.ArgumentParser(description="Bounded C8 V4/V5 communication audit")
    parser.add_argument("--trace-manifest", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--cases", type=int, default=DEFAULT_CASES)
    parser.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--variant", choices=VARIANTS, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.timeout_seconds < 1:
        parser.error("--timeout-seconds must be positive")
    if args.worker:
        if not args.variant:
            parser.error("--variant is required for a worker")
        print(json.dumps(run_worker(args.trace_manifest, args.variant, args.cases), allow_nan=False))
    else:
        print(json.dumps(run_parent(args.trace_manifest, args.output, count=args.cases,
                                    timeout=args.timeout_seconds), indent=2))


if __name__ == "__main__":
    main()
