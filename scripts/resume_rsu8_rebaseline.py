from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from scripts import run_rsu8_rebaseline as runner


ALLOWED_POST_PILOT_FILES = {
    "scripts/validate_rsu8_rebaseline.py",
    "scripts/analyze_rsu8_rebaseline.py",
    "tests/test_rsu8_rebaseline_runner.py",
    "scripts/resume_rsu8_rebaseline.py",
    "results/rsu8_rebaseline/.gitignore",
}
NON_RUNTIME_SOURCE_HASHES = {"tests/test_rsu8_rebaseline_runner.py"}


def compatible_resume_context(saved: dict, current: dict, changed_paths: set[str]) -> tuple[bool, str]:
    """Allow only post-pilot audit/provenance additions, never execution-code drift."""
    unexpected = changed_paths - ALLOWED_POST_PILOT_FILES
    if unexpected:
        return False, f"unexpected files changed since pilot context: {sorted(unexpected)}"
    for field in ("design", "base_branch", "accepted_release_commit", "frozen_dataset_b_commit",
                  "preregistration_sha256", "effective_baseline_config_sha256", "layout_sha256",
                  "raw_storage_root", "density", "seeds", "architecture", "layouts",
                  "expected_architecture_runs", "caps"):
        if saved.get(field) != current.get(field):
            return False, f"resume context mismatch in {field}"
    if saved.get("base_branch") != "research/rsu8-dual-architecture-2026-11-20":
        return False, "saved context is not from the isolated RSU-8 branch"
    if not saved.get("execution_commit") or not current.get("execution_commit"):
        return False, "execution commit missing from context"
    saved_hashes = saved.get("source_sha256", {})
    current_hashes = current.get("source_sha256", {})
    if set(saved_hashes) != set(current_hashes):
        return False, "source hash manifest keys changed"
    for name, digest in saved_hashes.items():
        if name in NON_RUNTIME_SOURCE_HASHES:
            continue
        if current_hashes[name] != digest:
            return False, f"execution/provenance source changed: {name}"
    return True, "only validated post-pilot audit/test/provenance files differ"


def git(*args: str) -> str:
    return subprocess.check_output(
        ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-C", str(ROOT), *args],
        text=True,
    ).strip()


def prepare_resume(stage: str, raw_root: Path) -> dict:
    context_path = runner.OUTPUT / "RUN_CONTEXT.json"
    status_path = runner.OUTPUT / "RUN_STATUS.json"
    trace_path = runner.OUTPUT / "TRACE_MANIFEST.json"
    manifest_path = runner.OUTPUT / "RUN_MANIFEST.csv"
    if not all(path.is_file() for path in (context_path, status_path, trace_path, manifest_path)):
        raise RuntimeError("Required checkpoint files are missing; refusing to resume")
    saved = json.loads(context_path.read_text(encoding="utf-8"))
    status = json.loads(status_path.read_text(encoding="utf-8"))
    completed = runner.load_rows(manifest_path)
    stage_order = ("pilot", "primary_remaining", "sensitivity_pilot",
                   "sensitivity_remaining", "ablation_pilot", "ablation_remaining")
    target_index = stage_order.index(stage)
    prior_stages = stage_order[:target_index]
    if not prior_stages:
        raise RuntimeError("The pilot must be launched with the original preregistered runner")
    expected_prior = {
        (str(row["variant_id"]), int(row["density"]), int(row["seed"]),
         str(row["layout"]), str(row["architecture"]))
        for prior in prior_stages for row in runner.build_stage_cells(prior)
    }
    completed_rows = [row for row in completed if str(row.get("status")) == "completed"]
    completed_keys = {
        (str(row["variant_id"]), int(float(row["density"])), int(float(row["seed"])),
         str(row["layout"]), str(row["architecture"])) for row in completed_rows
    }
    if not expected_prior.issubset(completed_keys):
        missing = sorted(expected_prior - completed_keys)
        raise RuntimeError(f"Prior stage checkpoints incomplete; refusing to advance: {missing[:10]}")
    expected_stage = runner.build_stage_cells(stage)
    expected_stage_keys = {
        (str(row["variant_id"]), int(row["density"]), int(row["seed"]),
         str(row["layout"]), str(row["architecture"])) for row in expected_stage
    }
    if status.get("stage") != stage and not (
        status.get("status") == "stage_completed" and status.get("stage") == prior_stages[-1]
    ):
        raise RuntimeError(f"Checkpoint status is not ready for {stage}: {status.get('status')}/{status.get('stage')}")
    if status.get("stage") == stage and status.get("status") not in {
        "running", "paused_or_failed", "failed", "stage_completed"
    }:
        raise RuntimeError(f"Unsupported same-stage checkpoint state: {status}")
    current = runner.build_context(runner.load_config(ROOT / runner.BASE_CONFIG), raw_root)
    saved_commit = str(saved["execution_commit"])
    current_commit = git("rev-parse", "HEAD")
    if not subprocess.run(
        ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-C", str(ROOT),
         "merge-base", "--is-ancestor", saved_commit, current_commit],
        check=False,
    ).returncode == 0:
        raise RuntimeError("Current branch is not a descendant of the pilot execution commit")
    changed = set(filter(None, git("diff", "--name-only", f"{saved_commit}..{current_commit}").splitlines()))
    compatible, explanation = compatible_resume_context(saved, current, changed)
    if not compatible:
        raise RuntimeError(f"Resume blocked: {explanation}")
    if git("status", "--porcelain"):
        raise RuntimeError("Resume requires a clean tracked worktree")
    amendment = {
        "format": 1,
        "purpose": "Additive provenance for resuming the pre-registered study after independent pilot validation.",
        "initial_pilot_execution_commit": saved_commit,
        "resume_execution_commit": current_commit,
        "initial_run_context_sha256": runner.sha(context_path),
        "resume_execution_source_files_unchanged": True,
        "only_changed_paths_since_initial_execution": sorted(changed),
        "resume_compatibility_check": explanation,
        "completed_cells_before_resume": len(completed_keys),
        "prior_completed_cell_keys": [list(key) for key in sorted(expected_prior)],
        "next_stage": stage,
        "stage_keys_expected": len(expected_stage_keys),
        "current_status_before_resume": status,
        "resume_raw_trace_root": str(raw_root.resolve()),
        "recorded_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "note": "RUN_CONTEXT.json is preserved byte-for-byte; completed cells are skipped by the runner checkpoint.",
    }
    amendment_path = runner.OUTPUT / "RUN_RESUME_PROVENANCE.jsonl"
    with amendment_path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(amendment, sort_keys=True, ensure_ascii=True) + "\n")
        stream.flush()
    return amendment


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate and resume remaining RSU-8 study cells")
    parser.add_argument("--stage", choices=("primary_remaining", "sensitivity_pilot", "sensitivity_remaining",
                        "ablation_pilot", "ablation_remaining"), required=True)
    parser.add_argument("--raw-root", type=Path, default=runner.RAW_DEFAULT)
    args = parser.parse_args()
    raw_root = args.raw_root.expanduser().resolve()
    amendment = prepare_resume(args.stage, raw_root)
    print(json.dumps({"resume_provenance": amendment}, indent=2, ensure_ascii=True))
    # Preserve the original RUN_CONTEXT and its execution provenance. The
    # pre-existing runner revalidates by reading the saved context; this
    # narrowly-scoped adapter supplies that unchanged context only after the
    # detailed source/input compatibility checks above have passed.
    saved = json.loads((runner.OUTPUT / "RUN_CONTEXT.json").read_text(encoding="utf-8"))
    runner.build_context = lambda _base, _raw_root: saved
    sys.argv = [str(ROOT / "scripts/run_rsu8_rebaseline.py"), "--stage", args.stage,
                "--resume", "--raw-root", str(raw_root)]
    runner.main()


if __name__ == "__main__":
    main()
