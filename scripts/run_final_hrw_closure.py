"""Sequential 258-cell A2 closure campaign with an eight-cell security gate.

The frozen 582-cell Dataset C and 16-cell diagnostic are reference-only. Raw
outputs live in results/final_hrw_ps_closure_v1/cells and are never overwritten.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import traceback
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from scripts import run_final_campaign as base  # noqa: E402
from vpuft.final_campaign_matrix import build_campaign_cells  # noqa: E402

FROZEN = ROOT / "results" / "final_rsu8_hrw_campaign"
DIAGNOSTIC = ROOT / "results" / "hrw_ps_recovery_diagnostic_v2"
OUT = ROOT / "results" / "final_hrw_ps_closure_v1"
MANIFEST = OUT / "RUN_MANIFEST.csv"
SPEC = OUT / "CAMPAIGN_SPEC.json"
STATUS = OUT / "RUN_STATUS.json"
LOCK = OUT / "CAMPAIGN.lock"
CELLS = OUT / "cells"
FIELDS = (*base.FIELDNAMES, "reference_cell_id", "diagnostic_cell_id",
          "diagnostic_events_enabled")
CAMPAIGN_ID = "final-hrw-ps-closure-v1"
PROFILES = ("normal", "coordinator_crash", "ack_then_stall", "transient_delay")


def _configure_base() -> None:
    base.CAMPAIGN = OUT
    base.CELLS = CELLS
    base.MANIFEST = MANIFEST
    base.STATUS = STATUS
    base.ERROR_LOG = OUT / "ERROR_LOG.jsonl"
    base.LOCK = LOCK
    base.TRACE_MANIFEST = FROZEN / "TRACE_MANIFEST.json"


def _commit() -> str:
    return subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                                   text=True).strip()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _pilot_key(row: dict) -> bool:
    return (int(row["density"]) in (20, 100) and int(row["seed"]) == 710001
            and row["stage"] in ("primary", "fault")
            and row["fault_profile"] in PROFILES)


def _planned() -> list[dict]:
    with (FROZEN / "RUN_MANIFEST.csv").open(newline="", encoding="utf-8") as handle:
        frozen = list(csv.DictReader(handle))
    with (DIAGNOSTIC / "RUN_MANIFEST.csv").open(newline="", encoding="utf-8") as handle:
        diagnostic = list(csv.DictReader(handle))
    source = [row for row in frozen if row["architecture"] == "A2"]
    diag_by_key = {(int(row["density"]), row["fault_profile"]): row
                   for row in diagnostic if row["architecture"] == "A2"}
    output = []
    for cell in build_campaign_cells():
        if cell["architecture"] != "A2":
            continue
        reference = next(row for row in source if all(
            str(row[key]) == str(cell[key]) for key in
            ("stage", "architecture", "layout", "density", "seed", "fault_profile",
             "sensitivity_factor", "sensitivity_level")))
        if reference["status"] != "completed_verified":
            raise RuntimeError("A2 frozen reference is not verified")
        row = {**cell, "trace_hash": reference["trace_hash"],
               "reference_cell_id": reference["cell_id"],
               "diagnostic_cell_id": (diag_by_key[(int(cell["density"]), cell["fault_profile"])]["cell_id"]
                                      if _pilot_key(cell) else ""),
               "diagnostic_events_enabled": "true"}
        if base._effective_hash(row) != reference["effective_config_hash"]:
            raise RuntimeError("A2 effective config differs from frozen reference")
        row["planned_key"] = base._sha(base._canonical({
            key: row[key] for key in ("stage", "architecture", "layout", "density", "seed",
                                      "fault_profile", "sensitivity_factor", "sensitivity_level",
                                      "trace_hash")}))
        output.append(row)
    output.sort(key=lambda row: (not _pilot_key(row),
                                 int(row["density"]), int(row["seed"]),
                                 PROFILES.index(row["fault_profile"]) if row["stage"] in
                                 ("primary", "fault") else 9,
                                 row["stage"], row["sensitivity_level"]))
    if len(output) != 258 or sum(_pilot_key(row) for row in output) != 8:
        raise RuntimeError("Final A2 matrix must contain 258 cells and eight pilot cells")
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
    keys = ("planned_key", "stage", "architecture", "layout", "density", "seed",
            "fault_profile", "sensitivity_factor", "sensitivity_level", "trace_hash",
            "reference_cell_id", "diagnostic_cell_id", "diagnostic_events_enabled")
    if len(rows) != 258 or any(any(str(row[k]) != str(plan[k]) for k in keys)
                               for row, plan in zip(rows, expected)):
        raise RuntimeError("A2 campaign manifest differs from frozen 258-cell plan")
    spec = json.loads(SPEC.read_text(encoding="utf-8"))
    if spec["campaign_id"] != CAMPAIGN_ID or spec["expected_cells"] != 258:
        raise RuntimeError("A2 campaign spec changed")
    if spec["frozen_manifest_sha256"] != base._sha((FROZEN / "RUN_MANIFEST.csv").read_bytes()):
        raise RuntimeError("Frozen 582-cell manifest changed")
    if spec["diagnostic_manifest_sha256"] != base._sha((DIAGNOSTIC / "RUN_MANIFEST.csv").read_bytes()):
        raise RuntimeError("Corrected diagnostic manifest changed")
    if any(row["code_commit"] and row["code_commit"] != spec["implementation_commit"]
           for row in rows):
        raise RuntimeError("A2 output implementation differs from campaign spec")


def _checkpoint(rows: list[dict], *, blocker: str | None = None,
                active: dict | None = None, resource: dict | None = None) -> None:
    complete = sum(row.get("status") == "completed_verified" for row in rows)
    base._write_atomic(STATUS, {
        "campaign_id": CAMPAIGN_ID, "implementation_commit": json.loads(
            SPEC.read_text(encoding="utf-8"))["implementation_commit"],
        "expected_cells": 258, "completed_verified_cells": complete,
        "pending_cells": 258 - complete,
        "pilot_completed": sum(_pilot_key(row) and row.get("status") == "completed_verified"
                               for row in rows),
        "pilot_gate_passed": (OUT / "PILOT_GATE.json").exists(),
        "active_runner_identity": {"pid": os.getpid()} if active else None,
        "active_cell": active["planned_key"] if active else None,
        "active_blocker": blocker, "resource_state": resource,
        "last_progress_utc": _now(), "output_dir": str(OUT),
        "safe_resume_command": f"& '{sys.executable}' scripts/run_final_hrw_closure.py resume",
    })


def _pilot_gate(rows: list[dict]) -> None:
    pilot = [row for row in rows if _pilot_key(row)]
    if len(pilot) != 8 or any(row["status"] != "completed_verified" for row in pilot):
        raise RuntimeError("Eight A2 pilot cells must verify before expansion")
    checks = []
    for row in pilot:
        cell = Path(row["output_dir"])
        reference = DIAGNOSTIC / "cells" / row["diagnostic_cell_id"]
        if not base._verify_output(cell, row, row["code_commit"]):
            raise RuntimeError("Pilot output hash failed")
        cases = json.loads((cell / "cases.json").read_text(encoding="utf-8"))
        old_cases = json.loads((reference / "cases.json").read_text(encoding="utf-8"))
        if cases != old_cases:
            raise RuntimeError("Pilot cases differ from corrected diagnostic")
        decisions = json.loads((cell / "decisions.json").read_text(encoding="utf-8"))
        old_decisions = json.loads((reference / "decisions.json").read_text(encoding="utf-8"))
        by_case = {decision["case_id"]: decision for decision in old_decisions}
        changes = [decision["case_id"] for decision in decisions if
                   (decision["committed"], decision["new_state"]) !=
                   (by_case[decision["case_id"]]["committed"],
                    by_case[decision["case_id"]]["new_state"])]
        if changes:
            raise RuntimeError(f"Unexplained pilot security changes: {changes[:5]}")
        ext = json.loads((cell / "extension_metrics.json").read_text(encoding="utf-8"))
        old_ext = json.loads((reference / "extension_metrics.json").read_text(encoding="utf-8"))
        if ext["hrw_false_recovery_activations"] > old_ext["hrw_false_recovery_activations"]:
            raise RuntimeError("Pilot increased false recovery activations")
        messages = json.loads((cell / "messages.json").read_text(encoding="utf-8"))
        old_messages = json.loads((reference / "messages.json").read_text(encoding="utf-8"))
        queries = sum(message["message_type"] == "HRW_STATUS_QUERY" for message in messages)
        old_queries = sum(message["message_type"] == "HRW_STATUS_QUERY"
                          for message in old_messages)
        if row["fault_profile"] == "normal" and queries >= old_queries:
            raise RuntimeError("Normal pilot did not reduce status queries")
        progress_acks = {(message["case_id"], message["receiver"]) for message in messages
                         if message["message_type"] == "HRW_EVIDENCE_ACK_PROGRESS"
                         and message["delivered_at"] is not None}
        if any((message["case_id"], message["sender"]) in progress_acks for message in messages
               if message["message_type"] == "HRW_STATUS_QUERY"):
            raise RuntimeError("Source queried after receiving a progress ACK")
        checks.append({"density": int(row["density"]), "fault_profile": row["fault_profile"],
                       "case_decisions_identical": True, "old_queries": old_queries,
                       "new_queries": queries,
                       "old_false_recoveries": old_ext["hrw_false_recovery_activations"],
                       "new_false_recoveries": ext["hrw_false_recovery_activations"]})
    base._write_atomic(OUT / "PILOT_GATE.json", {"status": "PASS", "checks": checks,
                                                "verified_at_utc": _now()})


def _instrumentation_control(rows: list[dict]) -> None:
    report = OUT / "INSTRUMENTATION_CONTROL.json"
    if report.exists():
        if json.loads(report.read_text(encoding="utf-8")).get("status") != "PASS":
            raise RuntimeError("Existing instrumentation control did not pass")
        return
    if not (OUT / "PILOT_GATE.json").exists():
        raise RuntimeError("Pilot security gate must pass before instrumentation control")
    pilot = next(row for row in rows if int(row["density"]) == 100 and
                 int(row["seed"]) == 710001 and row["fault_profile"] == "ack_then_stall"
                 and row["stage"] == "fault")
    control = dict(pilot)
    control.update({"status": "", "cell_id": "", "output_dir": "",
                    "diagnostic_events_enabled": ""})
    original_cells = base.CELLS
    try:
        base.CELLS = OUT / "instrumentation_control"
        base.CELLS.mkdir(exist_ok=True)
        resource = base._run_cell(control, _commit(), CAMPAIGN_ID + "-instrumentation-off")
    finally:
        base.CELLS = original_cells
    logged = Path(pilot["output_dir"])
    plain = Path(control["output_dir"])
    matched = {}
    for name in ("decisions.json", "messages.json", "consensus.json", "evidence.json",
                 "qualifications.json", "cases.json", "extension_metrics.json"):
        matched[name] = (logged / name).read_bytes() == (plain / name).read_bytes()
    left = json.loads((logged / "metrics.json").read_text(encoding="utf-8"))
    right = json.loads((plain / "metrics.json").read_text(encoding="utf-8"))
    for key in ("host_wall_seconds", "runtime_seconds"):
        left.pop(key, None)
        right.pop(key, None)
    matched["scientific_metrics"] = left == right
    matched["event_log_only_in_instrumented_cell"] = (
        (logged / "diagnostic_events.json").exists() and
        not (plain / "diagnostic_events.json").exists())
    if not all(matched.values()):
        raise RuntimeError(f"Full-trace instrumentation control failed: {matched}")
    base._write_atomic(report, {
        "status": "PASS", "instrumented_cell_id": pilot["cell_id"],
        "uninstrumented_cell_id": control["cell_id"],
        "checks": matched, "resource_preflight": resource,
        "verified_at_utc": _now(),
    })


@contextmanager
def _lock():
    token = {"pid": os.getpid(), "commit": _commit(),
             "purpose": "258-cell final A2 closure", "started_at_utc": _now()}
    try:
        fd = os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise RuntimeError("A2 campaign lock exists; inspect process identity") from exc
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
                                            "resume", "verify", "control"))
    parser.add_argument("--max-cells", type=int, default=None)
    args = parser.parse_args()
    _configure_base()
    if args.command == "initialize":
        if OUT.exists():
            raise FileExistsError("Final A2 output directory already exists")
        OUT.mkdir(parents=True)
        CELLS.mkdir()
        rows = _planned()
        _save(rows)
        base._write_atomic(SPEC, {
            "campaign_id": CAMPAIGN_ID, "expected_cells": 258,
            "implementation_commit": _commit(),
            "frozen_582_commit": "96e874db0b5f0d9e091d8e22e54541ed7cda8e20",
            "corrected_diagnostic_commit": "aa3a7e5832bc43856409daeed6cf1b3759265aa6",
            "frozen_manifest_sha256": base._sha((FROZEN / "RUN_MANIFEST.csv").read_bytes()),
            "diagnostic_manifest_sha256": base._sha((DIAGNOSTIC / "RUN_MANIFEST.csv").read_bytes()),
            "trace_manifest_sha256": base._sha((FROZEN / "TRACE_MANIFEST.json").read_bytes()),
            "worker_count": 1, "ram_gate_bytes": base.MIN_RAM,
            "free_disk_reserve_bytes": base.MIN_FREE_DISK,
        })
        _checkpoint(rows)
        print(json.dumps({"initialized": 258, "pilot_cells": 8, "output_dir": str(OUT)}))
        return 0
    rows = _read()
    _validate(rows)
    if args.command == "control":
        if _commit() != json.loads(SPEC.read_text(encoding="utf-8"))["implementation_commit"]:
            raise RuntimeError("Control requires the frozen implementation commit")
        with _lock():
            _instrumentation_control(rows)
            _checkpoint(rows)
        print(json.dumps({"instrumentation_control": "PASS"}))
        return 0
    if args.command in {"validate", "status", "verify"}:
        verified = sum(row["status"] == "completed_verified" and
                       base._verify_output(Path(row["output_dir"]), row, row["code_commit"])
                       for row in rows)
        recorded = sum(row["status"] == "completed_verified" for row in rows)
        if verified != recorded:
            raise RuntimeError("Completed final A2 cell failed SHA/identity verification")
        print(json.dumps({"verified": verified, "planned": 258, "pending": 258 - verified,
                          "pilot_gate_passed": (OUT / "PILOT_GATE.json").exists()}))
        return 0
    if args.max_cells is not None and args.max_cells < 1:
        raise ValueError("--max-cells must be positive")
    if any(row["status"] != "completed_verified" for row in rows):
        if _commit() != json.loads(SPEC.read_text(encoding="utf-8"))["implementation_commit"]:
            raise RuntimeError("Pending final A2 cells require the frozen implementation commit")
        changed = subprocess.check_output(["git", "-C", str(ROOT), "status", "--porcelain",
                                           "--", "src", "scripts"], text=True).strip()
        if changed:
            raise RuntimeError("Commit implementation and runner before execution")
    with _lock():
        processed = 0
        for row in rows:
            if row["status"] == "completed_verified":
                if not base._verify_output(Path(row["output_dir"]), row, row["code_commit"]):
                    raise RuntimeError("Previously verified A2 cell failed checkpoint validation")
                continue
            if not _pilot_key(row) and not (OUT / "PILOT_GATE.json").exists():
                _pilot_gate(rows)
            if not _pilot_key(row) and not (OUT / "INSTRUMENTATION_CONTROL.json").exists():
                _instrumentation_control(rows)
            _checkpoint(rows, active=row)
            try:
                resource = base._run_cell(row, _commit(), CAMPAIGN_ID)
            except BaseException as exc:
                row["status"] = "failed"
                row["retry_count"] = str(int(row.get("retry_count") or 0) + 1)
                row["last_error"] = str(exc)
                _save(rows)
                _checkpoint(rows, blocker=str(exc))
                with (OUT / "ERROR_LOG.jsonl").open("a", encoding="utf-8") as log:
                    log.write(json.dumps({"at_utc": _now(), "cell": row["planned_key"],
                                          "traceback": traceback.format_exc()}) + "\n")
                raise
            _save(rows)
            _checkpoint(rows, resource=resource)
            processed += 1
            print(json.dumps({"completed_this_run": processed, "cell_id": row["cell_id"],
                              "stage": row["stage"], "density": row["density"],
                              "seed": row["seed"], "fault": row["fault_profile"],
                              "available_ram_bytes": resource["available_ram_bytes"],
                              "free_disk_bytes": resource["free_disk_bytes"]}), flush=True)
            if args.max_cells is not None and processed >= args.max_cells:
                break
        if sum(row["status"] == "completed_verified" for row in rows) == 8:
            _pilot_gate(rows)
            _instrumentation_control(rows)
            _checkpoint(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
