from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
os.chdir(ROOT)

from scripts.run_rsu8_rebaseline import (
    OUTPUT,
    RAW_DEFAULT,
    WINDOW,
    _read_archived_events,
    _trace_archive_ok,
    canonical_sha,
)
from scripts.rsu8_rebaseline_harness import (
    build_common_case_universe,
    central_availability_draws,
    classify_decision_availability,
    validate_shared_input_pair,
)
from scripts.sensitivity_opportunities import (
    build_base_emission_times,
    emission_time_for_message,
    evaluate_attack_opportunities,
    first_committed_revocations,
    opportunity_case_id,
)
from vpuft.state_aware_evaluation import state_aware_first_revocation_metrics


KEY = ("variant_id", "density", "seed", "layout", "architecture")
OPPORTUNITY_FIELDS = (
    "attack_message_opportunities", "observed_attack_messages", "rsu_observed_attack_messages",
    "unobserved_attack_messages", "successfully_detected_attack_messages",
    "missed_attack_messages", "protected_attack_messages",
)


def expected_validation_counts(stage: str) -> tuple[int, int]:
    """Return cumulative architecture-cell and trace-pair counts for a validator stage."""
    if stage == "pilot":
        return 16, 4
    if stage == "primary_remaining":
        # RUN_MANIFEST and result tables are cumulative: 16 pilot + 184 remaining cells.
        return 200, 50
    if stage == "sensitivity_pilot":
        # Six C8-only factors over four pilot traces and two architectures.
        return 248, 50
    if stage == "sensitivity_remaining":
        # Baseline plus both preregistered halves of the six-factor sensitivity study.
        return 296, 50
    if stage == "ablation_pilot":
        # Add the 16 C8 ablation pilot cells to the validated baseline and sensitivity rows.
        return 312, 50
    if stage == "ablation_remaining":
        # Add the remaining 16 C8 ablation cells; all 50 paired input traces remain in scope.
        return 328, 50
    raise ValueError(f"unsupported validation stage: {stage}")


def _key(row: dict) -> tuple:
    return (str(row["variant_id"]), int(row["density"]), int(row["seed"]),
            str(row["layout"]), str(row["architecture"]))


def _close(left, right, *, tolerance: float = 1e-12) -> bool:
    return math.isclose(float(left), float(right), rel_tol=0.0, abs_tol=tolerance)


def _truth(value) -> bool:
    if value is None or pd.isna(value):
        return False
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return bool(int(float(value)))


def recompute_method_b(rows: list[dict]) -> dict[str, int | float]:
    """Recompute state-aware metrics from recorded decisions, independently of run metrics."""
    if len({str(row["case_id"]) for row in rows}) != len(rows):
        raise ValueError("duplicate case decision identity")
    frame = pd.DataFrame([{
        "case_id": row["case_id"], "vehicle_id": row["vehicle_id"],
        "seed": int(row["seed"]), "architecture": row["architecture"],
        "ground_truth_malicious": int(row["ground_truth_malicious"]),
        "committed": int(row["committed"]), "new_state": row["new_state"],
        "topology": "urban_roundabout", "vehicle_count": int(row["density"]),
        "backhaul_extra_latency_ms": 100.0 if row["architecture"] == "C100" else 0.0,
    } for row in rows])
    metrics = state_aware_first_revocation_metrics(frame, window_seconds=WINDOW)
    if len(metrics) != 1:
        raise ValueError(f"expected one Method B metric row, got {len(metrics)}")
    result = metrics.iloc[0].to_dict()
    return {
        "TP": int(result["TP"]), "FP": int(result["FP"]),
        "TN": int(result["TN"]), "FN": int(result["FN"]),
        "eligible_windows": int(result["at_risk_windows"]),
        "terminal_excluded_windows": int(result["excluded_post_revocation_windows"]),
        "precision": float(result["precision"]), "recall": float(result["recall"]),
        "false_revocation_rate": float(result["false_revocation_rate"]),
        "f1": float(result["f1"]), "mcc": float(result["mcc"]),
    }


def _verify_case_pair(rows: list[dict], metric: dict) -> dict:
    summary = recompute_method_b(rows)
    expected = {
        "TP": int(metric["TP"]), "FP": int(metric["FP"]),
        "TN": int(metric["TN"]), "FN": int(metric["FN"]),
        "eligible_windows": int(metric["case_window_eligible"]),
        "terminal_excluded_windows": int(metric["terminal_excluded_windows"]),
    }
    for name, value in expected.items():
        if summary[name] != value:
            raise ValueError(f"Method B {name} mismatch: recomputed={summary[name]}, recorded={value}")
    float_fields = {
        "precision": "trust_precision", "recall": "malicious_revocation_recall",
        "false_revocation_rate": "false_revocation_rate", "f1": "trust_f1", "mcc": "mcc",
    }
    for calculated, recorded in float_fields.items():
        if not _close(summary[calculated], metric[recorded]):
            raise ValueError(f"Method B {calculated} mismatch: {summary[calculated]} != {metric[recorded]}")
    return summary


def _verify_trace_pair(trace: dict) -> tuple[list, list, list[dict], list[dict], dict]:
    layouts = trace["layouts"]
    if set(layouts) != {"C6", "C8"}:
        raise ValueError("trace does not contain exactly C6 and C8")
    for record in layouts.values():
        if not _trace_archive_ok(record):
            raise ValueError(f"trace archive/hash verification failed for {record['path']}")
    pairing = validate_shared_input_pair(layouts["C6"]["path"], layouts["C8"]["path"])
    if pairing["sha256"] != trace["paired_input_hashes"]:
        raise ValueError("paired input fingerprints disagree with TRACE_MANIFEST")
    c6_events = _read_archived_events(Path(layouts["C6"]["path"]))
    c8_events = _read_archived_events(Path(layouts["C8"]["path"]))
    c6_dir, c8_dir = Path(layouts["C6"]["path"]), Path(layouts["C8"]["path"])
    messages = pd.read_csv(c6_dir / "generated_messages.csv.gz", compression="gzip")
    mobility = pd.read_csv(c6_dir / "mobility_trace.csv.gz", compression="gzip")
    attacks = messages[messages["ground_truth_malicious"].astype(str).str.lower().isin(("true", "1"))].to_dict("records")
    emissions = build_base_emission_times(mobility.to_dict("records"), seed=int(trace["seed"]))
    union_case_open = {}
    for layout_events in (c6_events, c8_events):
        for event in layout_events:
            if str(event.source_kind.value).lower() != "rsu":
                continue
            window_open = math.floor(max(0.0, float(event.detected_at)) / WINDOW) * WINDOW
            union_case_open[str(event.case_id)] = float(window_open)
    draws = central_availability_draws(union_case_open, int(trace["seed"]))
    return c6_events, c8_events, attacks, mobility.to_dict("records"), {
        "emissions": emissions, "union_case_open": union_case_open,
        "availability_draws": draws, "c6_dir": c6_dir, "c8_dir": c8_dir,
    }


def validate_stage(*, output: Path = OUTPUT, raw_root: Path = RAW_DEFAULT,
                   stage: str = "pilot") -> dict:
    expected_cells, expected_traces = expected_validation_counts(stage)
    manifest = pd.read_csv(output / "RUN_MANIFEST.csv").to_dict("records")
    metrics = pd.read_csv(output / "METRICS_BY_SEED.csv").to_dict("records")
    decisions = pd.read_csv(output / "CASE_DECISIONS.csv").to_dict("records")
    opportunities = pd.read_csv(output / "FIXED_OPPORTUNITIES.csv").to_dict("records")
    common = pd.read_csv(output / "COMMON_CASE_UNIVERSE.csv").to_dict("records")
    availability = pd.read_csv(output / "DECISION_AVAILABILITY.csv").to_dict("records")
    trace_manifest = json.loads((output / "TRACE_MANIFEST.json").read_text(encoding="utf-8"))
    status = json.loads((output / "RUN_STATUS.json").read_text(encoding="utf-8"))
    if status["status"] != "stage_completed" or status["stage"] != stage:
        raise ValueError(f"stage status is not complete for {stage}")
    stage_keys = {_key(row) for row in manifest if str(row["status"]) == "completed"}
    if len(stage_keys) != len(manifest) or len(manifest) != expected_cells:
        raise ValueError(f"{stage} must have exactly {expected_cells} unique completed architecture cells and no failed rows")
    if len(metrics) != expected_cells or {_key(row) for row in metrics} != stage_keys:
        raise ValueError(f"{stage} metrics do not match completed cell manifest")
    if len(trace_manifest.get("traces", [])) != expected_traces:
        raise ValueError(f"{stage} must contain {expected_traces} paired density-seed traces")

    trace_index = {(int(row["density"]), int(row["seed"])): row for row in trace_manifest["traces"]}
    if len(trace_index) != expected_traces:
        raise ValueError(f"duplicate {stage} trace pair")
    trace_cache = {}
    for key, record in trace_index.items():
        if stage == "pilot":
            expected_trace_keys = {(20, 710001), (20, 710002), (100, 710001), (100, 710002)}
        else:
            expected_trace_keys = {(density, seed) for density in (20, 40, 60, 80, 100)
                                   for seed in range(710001, 710011)}
        if (key[0], key[1]) not in expected_trace_keys:
            raise ValueError(f"unexpected {stage} trace key: {key}")
        trace_cache[key] = _verify_trace_pair(record)
    if set(trace_index) != expected_trace_keys:
        raise ValueError(f"{stage} trace manifest does not contain the exact preregistered density/seed set")

    decision_groups: dict[tuple, list[dict]] = {}
    for row in decisions:
        decision_groups.setdefault(_key(row), []).append(row)
    opportunity_groups = {_key(row): row for row in opportunities}
    if len(opportunity_groups) != expected_cells or set(opportunity_groups) != stage_keys:
        raise ValueError("fixed-opportunity table does not match completed cells")
    common_groups: dict[tuple, list[dict]] = {}
    for row in common:
        common_groups.setdefault(_key(row), []).append(row)
    availability_groups: dict[tuple, list[dict]] = {}
    for row in availability:
        availability_groups.setdefault(_key(row), []).append(row)

    comparisons = []
    by_cell = {_key(row): row for row in metrics}
    for run_key in sorted(stage_keys):
        if run_key not in decision_groups:
            raise ValueError(f"missing case decisions for {run_key}")
        case_rows = decision_groups[run_key]
        metric = by_cell[run_key]
        if int(metric["case_count"]) != len(case_rows):
            raise ValueError(f"decision-row count mismatch for {run_key}")
        method_b = _verify_case_pair(case_rows, metric)
        density, seed, layout = int(metric["density"]), int(metric["seed"]), str(metric["layout"])
        architecture = str(metric["architecture"])
        trace = trace_index[(density, seed)]
        layout_record = trace["layouts"][layout]
        run_record = next(row for row in manifest if _key(row) == run_key)
        for field, expected in (
            ("mobility_sha256", trace["paired_input_hashes"]["mobility_trace.csv"]),
            ("messages_sha256", trace["paired_input_hashes"]["generated_messages.csv"]),
            ("ground_truth_sha256", trace["paired_input_hashes"]["attack_ground_truth.csv"]),
        ):
            if str(run_record[field]) != expected:
                raise ValueError(f"{field} mismatch in {run_key}")
        if str(run_record["trace_sha256"]) != str(metric["trace_sha256"]):
            raise ValueError(f"trace fingerprint mismatch in {run_key}")

        c6_events, c8_events, attacks, mobility_rows, cached = trace_cache[(density, seed)]
        events = c6_events if layout == "C6" else c8_events
        attack_ids = {str(row["message_id"]) for row in attacks}
        observed_ids = {str(event.message_id) for event in events} & attack_ids
        fixed = opportunity_groups[run_key]
        if int(fixed["attack_message_opportunities"]) != len(attack_ids):
            raise ValueError(f"opportunity denominator mismatch in {run_key}")
        if int(fixed["observed_attack_messages"]) != len(observed_ids):
            raise ValueError(f"observed opportunity count mismatch in {run_key}")
        if str(fixed["attack_opportunity_denominator_sha256"]) != canonical_sha(sorted(attack_ids)):
            raise ValueError(f"opportunity denominator fingerprint mismatch in {run_key}")
        observations = [{
            "message_id": event.message_id, "case_id": event.case_id, "seed": event.seed,
            "vehicle_id": event.vehicle_id, "detected_at": event.detected_at,
            "source_kind": event.source_kind.value, "observation_root_id": event.observation_root_id,
        } for event in events]
        rederived = evaluate_attack_opportunities(
            attacks, observations, case_rows, cached["emissions"], seed=seed, window_seconds=WINDOW,
        )
        for field in OPPORTUNITY_FIELDS:
            if int(fixed[field]) != int(rederived[field]):
                raise ValueError(f"fixed-opportunity {field} mismatch in {run_key}")
        for number_field, fraction_field in (
            ("successfully_detected_attack_messages", "opportunity_detection_recall"),
            ("protected_attack_messages", "protected_opportunity_fraction"),
        ):
            total = int(fixed["attack_message_opportunities"])
            expected_fraction = int(fixed[number_field]) / total if total else 0.0
            if not _close(expected_fraction, fixed[fraction_field]):
                raise ValueError(f"fixed-opportunity fraction mismatch in {run_key}: {fraction_field}")

        common_rows = common_groups.get(run_key, [])
        expected_common = build_common_case_universe(
            (event.case_id for event in (*c6_events, *c8_events)), attacks, cached["emissions"],
            seed=seed, window_seconds=WINDOW,
        )
        if {str(row["case_id"]): int(row["ground_truth_malicious"]) for row in common_rows} != expected_common:
            raise ValueError(f"common case universe mismatch in {run_key}")

        availability_rows = availability_groups.get(run_key, [])
        malicious_common_ids = {case_id for case_id, truth in expected_common.items() if truth}
        availability_by_case = {str(row["case_id"]): row for row in availability_rows}
        if len(availability_by_case) != len(availability_rows) or set(availability_by_case) != malicious_common_ids:
            raise ValueError(f"Decision Availability case universe mismatch in {run_key}")
        decision_by_case = {str(row["case_id"]): row for row in case_rows}
        for case_id, availability_row in availability_by_case.items():
            decision = decision_by_case.get(case_id)
            if decision is None:
                terminal = str(availability_row["category"]) == "already_terminal"
                qe_qualified = None
                committed, state, reason, central_available = False, "quarantined", "no_runtime_case_no_observation", None
            else:
                terminal = str(decision["reason"]) == "already_revoked_terminal_state"
                raw_q = decision.get("first_qe_qualified")
                qe_qualified = None if pd.isna(raw_q) else bool(int(float(raw_q)))
                committed = _truth(decision["committed"])
                state, reason = str(decision["new_state"]), str(decision["reason"])
                raw_available = decision.get("central_server_assignment_available")
                central_available = (None if raw_available is None or pd.isna(raw_available)
                                     else str(raw_available).lower() == "true")
            expected_category = classify_decision_availability(
                ground_truth_malicious=True, terminal_before_start=terminal,
                qe_qualified=qe_qualified, architecture=architecture, reason=reason,
                committed=committed, new_state=state, central_available=central_available,
            )
            if str(availability_row["category"]) != expected_category:
                raise ValueError(f"Decision Availability category mismatch: {run_key}, {case_id}")
        qualified_denominator = sum(
            int(not (str(row["category"]) == "already_terminal") and
                _truth(row.get("first_qe_qualified")))
            for row in availability_rows
        )
        successful = sum(str(row["category"]) == "successful_committed_revocation" for row in availability_rows)
        if int(metric["decision_availability_qualified_denominator"]) != qualified_denominator:
            raise ValueError(f"Decision Availability denominator mismatch in {run_key}")
        if int(metric["decision_availability_successes"]) != successful:
            raise ValueError(f"Decision Availability success count mismatch in {run_key}")

        if architecture == "C100":
            draws = cached["availability_draws"]
            for row in case_rows:
                case_id = str(row["case_id"])
                expected_draw = draws.get(case_id)
                actual_draw = row.get("central_server_availability_draw")
                if expected_draw is None or actual_draw is None or not _close(expected_draw, actual_draw):
                    raise ValueError(f"C100 paired availability draw mismatch: {run_key}, {case_id}")
                expected_available = expected_draw <= 0.995
                actual_available = str(row["central_server_assignment_available"]).lower() == "true"
                if expected_available != actual_available:
                    raise ValueError(f"C100 availability assignment mismatch: {run_key}, {case_id}")
        comparisons.append({
            "density": density, "seed": seed, "layout": layout,
            "architecture": architecture, "cases": len(case_rows),
            "TP": method_b["TP"], "FP": method_b["FP"], "TN": method_b["TN"], "FN": method_b["FN"],
            "eligible_windows": method_b["eligible_windows"],
            "terminal_excluded_windows": method_b["terminal_excluded_windows"],
            "opportunities": int(fixed["attack_message_opportunities"]),
            "observed_opportunities": len(observed_ids),
            "detected_opportunities": int(fixed["successfully_detected_attack_messages"]),
            "protected_opportunities": int(fixed["protected_attack_messages"]),
        })

    obs_sets = {}
    for density, seed in trace_index:
        c6_events, c8_events, attacks, _mobility, _cached = trace_cache[(density, seed)]
        attack_ids = {str(row["message_id"]) for row in attacks}
        obs_sets[(density, seed, "C6")] = {str(e.message_id) for e in c6_events} & attack_ids
        obs_sets[(density, seed, "C8")] = {str(e.message_id) for e in c8_events} & attack_ids
    layout_gains = []
    false_revocation_changes = []
    for density, seed in trace_index:
        lost = obs_sets[(density, seed, "C6")] - obs_sets[(density, seed, "C8")]
        gained = obs_sets[(density, seed, "C8")] - obs_sets[(density, seed, "C6")]
        layout_gains.append({"density": density, "seed": seed,
                             "observed_ids_gained": len(gained), "observed_ids_lost": len(lost),
                             "no_observed_opportunity_lost": not bool(lost)})
        for architecture in ("C100", "Distributed"):
            c6_key = ("baseline", density, seed, "C6", architecture)
            c8_key = ("baseline", density, seed, "C8", architecture)
            benign_fp = {}
            for layout, run_key in (("C6", c6_key), ("C8", c8_key)):
                benign_fp[layout] = {
                    str(row["case_id"]) for row in decision_groups[run_key]
                    if int(row["ground_truth_malicious"]) == 0
                    and str(row["new_state"]).lower() == "revoked"
                    and _truth(row["committed"])
                    and str(row["reason"]) != "already_revoked_terminal_state"
                }
            false_revocation_changes.append({
                "density": density, "seed": seed, "architecture": architecture,
                "new_candidate_fp_case_ids": sorted(benign_fp["C8"] - benign_fp["C6"]),
                "removed_fp_case_ids": sorted(benign_fp["C6"] - benign_fp["C8"]),
            })

    report = {
        "validation": "passed", "stage": stage, "completed_architecture_cells": len(stage_keys),
        "paired_trace_cells": len(trace_index), "all_pair_input_hashes_match": True,
        "all_archives_verified": True, "method_b_rows_independently_recomputed": len(metrics),
        "fixed_opportunity_rows_independently_recomputed": len(opportunities),
        "central_availability_union_case_draws_verified": True,
        "layout_observation_differences": layout_gains,
        "no_observed_opportunity_lost_in_any_pair": all(x["no_observed_opportunity_lost"] for x in layout_gains),
        "false_revocation_case_differences": false_revocation_changes,
        "no_new_false_positive_case_ids": all(not row["new_candidate_fp_case_ids"] for row in false_revocation_changes),
        "comparisons": comparisons,
        "raw_trace_root": str(raw_root), "output_dir": str(output),
    }
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Independently validate RSU-8 rebaseline outputs")
    parser.add_argument("--stage", choices=("pilot", "primary_remaining", "sensitivity_pilot", "sensitivity_remaining", "ablation_pilot", "ablation_remaining"), default="pilot")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--raw-root", type=Path, default=RAW_DEFAULT)
    args = parser.parse_args()
    print(json.dumps(validate_stage(output=args.output, raw_root=args.raw_root, stage=args.stage),
                     indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
