"""Measure pre-campaign transport timing to freeze HRW-PS recovery timeouts."""

from __future__ import annotations

import argparse
import json
import math
from datetime import datetime, timezone
from pathlib import Path


def percentile(values: list[float], q: float) -> float:
    if not values:
        raise ValueError("No timing samples")
    ordered = sorted(values)
    position = (len(ordered) - 1) * q
    lower = math.floor(position)
    upper = math.ceil(position)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def calibrate(pilots: list[Path]) -> dict:
    delivery = []
    post_window_progress = []
    records = []
    for path in pilots:
        context = json.loads((path / "RUN_CONTEXT.json").read_text(encoding="utf-8"))
        if context["architecture"] != "A1" or context["profile"] != "primary_original_evidence":
            raise ValueError("Timeout calibration requires clean A1 baseline pilots")
        messages = json.loads((path / "messages.json").read_text(encoding="utf-8"))
        samples = [float(m["delivered_at"]) - float(m["sent_at"])
                   for m in messages if m["message_type"] == "RSU_EVIDENCE_EXCHANGE"
                   and m["delivered_at"] is not None]
        if not samples:
            raise ValueError(f"No delivered evidence samples in {path}")
        delivery.extend(samples)
        cases = {case["case_id"]: case for case in json.loads(
            (path / "cases.json").read_text(encoding="utf-8"))}
        first = {}
        for row in json.loads((path / "qualifications.json").read_text(encoding="utf-8")):
            first[row["case_id"]] = min(first.get(row["case_id"], float("inf")),
                                         float(row["time"]))
        for case_id, time in first.items():
            post_window_progress.append(max(0.0, time - (float(cases[case_id]["opened_at"]) + 15.0)))
        records.append({"architecture": "A1", "density": context["density"],
                        "seed": context["seed"], "code_commit": context["code_commit"],
                        "trace_hash": context["trace_hash"], "delivered_samples": len(samples),
                        "first_qualification_samples": len(first)})
    # One forward hop and one explicit ACK need two measured tail hops. Add a
    # fixed 50 ms guard for scheduling/queue variance; no detection metric is
    # used in this selection. Progress is checked only after the 15 s window.
    tail = percentile(delivery, 0.999)
    delivery_timeout = math.ceil((2.0 * tail + 0.050) * 1000.0) / 1000.0
    progress_tail = percentile(post_window_progress, 0.999)
    progress_timeout = math.ceil((max(progress_tail, 2.0 * tail) + 0.100) * 1000.0) / 1000.0
    return {
        "status": "pilot_calibration_proposal_not_yet_frozen",
        "measured_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_pilots": records,
        "delivery_samples": len(delivery),
        "first_qualification_samples": len(post_window_progress),
        "delivery_seconds": {"p95": percentile(delivery, 0.95),
                             "p99": percentile(delivery, 0.99),
                             "p99_9": tail, "max": max(delivery)},
        "progress_after_window_seconds": {"p99_9": progress_tail,
                                          "max": max(post_window_progress)},
        "proposed_delivery_timeout_seconds": delivery_timeout,
        "proposed_progress_timeout_seconds": progress_timeout,
        "selection_rule": "ceil_ms(2 * measured evidence-hop p99.9 + 50 ms); progress=ceil_ms(max(post-window qualification p99.9, 2 * hop p99.9) + 100 ms)",
        "case_window_seconds": 15.0,
        "uses_recall_or_outcomes_to_select_timeout": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pilot", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = calibrate(args.pilot)
    if args.output.exists():
        raise FileExistsError(args.output)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: result[key] for key in (
        "delivery_samples", "first_qualification_samples",
        "proposed_delivery_timeout_seconds", "proposed_progress_timeout_seconds")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
