from dataclasses import asdict
import json
import sys
from types import SimpleNamespace

import pytest
import time

from scripts.run_rsu8_v5_rebaseline import (
    build_v5_baseline, enforce_resource_budget, pending_cells, reconcile_cell_timing,
    run_with_timeout, stage_cells,
)
from vpuft.architectures.distributed_extension import replica_membership
from vpuft.config import load_config
from scripts.run_rsu8_rebaseline import canonical_sha
import scripts.run_rsu8_v5_rebaseline as runner


def test_v5_baseline_preserves_dataset_b_decision_rules():
    historical = load_config("results/urban_roundabout_campaign_corrected_final/effective_config.json")
    config = build_v5_baseline()
    assert asdict(config.weights) == asdict(historical.weights)
    assert config.policies == historical.policies
    assert asdict(config.detector) == asdict(historical.detector)
    assert config.pbft.validators == ("rsu-1", "rsu-2", "rsu-3", "rsu-4", "rsu-5")
    assert config.pbft.max_byzantine == 1
    assert config.pbft.resolved_quorum == 4
    assert config.simulation.rsu_count == 8
    assert config.distributed_extension.sensing_only_rsu_ids == ("rsu-6", "rsu-7", "rsu-8")
    assert replica_membership(config.pbft.validators, config.simulation.rsu_count,
                              config.distributed_extension.sensing_only_rsu_ids) == config.pbft.validators
    assert not config.distributed_extension.evidence_availability_enabled
    assert config.distributed_extension.coordinator_strategy == historical.distributed_extension.coordinator_strategy
    extension_changes = {key for key, value in asdict(config.distributed_extension).items()
                         if value != asdict(historical.distributed_extension)[key]}
    assert extension_changes == {"coordinator_pool", "membership_epoch", "sensing_only_rsu_ids"}


def test_signed_availability_is_an_explicit_separate_v5_profile():
    primary = build_v5_baseline()
    signed = build_v5_baseline(profile="signed_evidence_availability")
    assert signed.distributed_extension.evidence_availability_enabled
    assert signed.pbft == primary.pbft
    assert signed.weights == primary.weights
    assert signed.policies == primary.policies
    assert signed.detector == primary.detector
    assert canonical_sha(asdict(signed)) == "49a056fa44d5771cd248ad04a8a8ac66143fa7a20cfc190c62a6a8795fb16640"
    assert canonical_sha(asdict(primary)) == "acf172de3e4e8ccf2f01581c79dc7dd4c202c70e1915d7e8e34d7541216da759"
    with pytest.raises(ValueError, match="profile"):
        build_v5_baseline(profile="unknown")


def test_v5_stages_are_distinct_and_bounded():
    smoke = stage_cells("smoke")
    primary = stage_cells("primary")
    sensitivity = stage_cells("sensitivity")
    ablation = stage_cells("ablation")
    assert len(smoke) == 2
    assert {(c["layout"], c["architecture"]) for c in smoke} == {
        ("C8", "C100"), ("C8", "Distributed")
    }
    assert len(primary) == 200
    assert len(sensitivity) == 96
    assert len(ablation) == 32
    assert {c["variant_id"] for c in sensitivity} == {
        "freshness_12s", "freshness_30s", "position_sources_1",
        "position_sources_3", "pdr_0.95", "pdr_1.00",
    }
    assert {c["variant_id"] for c in ablation} == {
        "ablation_A_report_mass", "ablation_C_no_diversity_gates"
    }


def test_resume_skips_only_completed_cells_and_rejects_unknown_cells():
    cells = stage_cells("smoke")
    completed = {**cells[0], "status": "completed"}
    assert pending_cells(cells, [completed]) == [cells[1]]
    with pytest.raises(RuntimeError, match="outside the requested stage"):
        pending_cells(cells, [{**completed, "seed": 999999}])
    with pytest.raises(RuntimeError, match="Duplicate"):
        pending_cells(cells, [completed, completed])


def test_full_stage_resource_budget_stops_before_excess_work():
    enforce_resource_budget(active_seconds=21_599, output_bytes=9_999_999_999,
                            free_bytes=20_000_000_000)
    with pytest.raises(TimeoutError, match="wall-time"):
        enforce_resource_budget(active_seconds=21_600, output_bytes=0,
                                free_bytes=30_000_000_000)
    with pytest.raises(RuntimeError, match="output cap"):
        enforce_resource_budget(active_seconds=0, output_bytes=10_000_000_001,
                                free_bytes=30_000_000_000)
    with pytest.raises(RuntimeError, match="free-space"):
        enforce_resource_budget(active_seconds=0, output_bytes=0,
                                free_bytes=19_999_999_999)


def test_parent_enforces_single_cell_timeout():
    assert run_with_timeout(pow, args=(2, 3), timeout_seconds=10) == 8
    value, usage = run_with_timeout(pow, args=(2, 3), timeout_seconds=10,
                                    include_resource_usage=True)
    assert value == 8
    if sys.platform == "win32":
        assert usage["peak_working_set_bytes"] > 0
    else:
        assert usage["peak_working_set_bytes"] is None
    with pytest.raises(TimeoutError, match="cell timeout"):
        run_with_timeout(time.sleep, args=(2,), timeout_seconds=0.1)


def test_parent_monotonic_timing_replaces_unreliable_worker_wall_value():
    metric, manifest = reconcile_cell_timing({"wall_seconds": 10978.719},
                                             {"wall_seconds": 10978.719},
                                             monotonic_seconds=35.5,
                                             perf_counter_seconds=35.6)
    assert metric["wall_seconds"] == manifest["wall_seconds"] == 35.5
    assert metric["worker_wall_seconds_diagnostic"] == 10978.719
    assert manifest["host_clocks_agree"]


def _mocked_campaign(monkeypatch, tmp_path, *, free_memory_bytes=3 * 1024**3):
    cells = [dict(variant_id="baseline", density=density, seed=710001,
                  layout="C8", architecture="Distributed") for density in (20, 40, 60)]
    archive = tmp_path / "trace_manifest.json"
    archive.write_text(json.dumps({"traces": [
        {"density": cell["density"], "seed": cell["seed"], "layouts": {"C6": {}, "C8": {}}}
        for cell in cells
    ]}), encoding="utf-8")
    base = build_v5_baseline()
    monkeypatch.setattr(runner, "build_v5_baseline", lambda **_kwargs: base)
    monkeypatch.setattr(runner, "effective_variants", lambda _base: {"baseline": {"config": base}})
    monkeypatch.setattr(runner, "stage_cells", lambda _stage: cells)
    monkeypatch.setattr(runner, "_trace_archive_ok", lambda _record: True)
    monkeypatch.setattr(runner, "tree_bytes", lambda _path: 0)
    monkeypatch.setattr(runner.shutil, "disk_usage", lambda _path: SimpleNamespace(free=30_000_000_000))
    memory = {"free": free_memory_bytes}
    monkeypatch.setattr(runner, "available_physical_memory_bytes", lambda: memory["free"], raising=False)
    calls = []

    def fake_run(_function, *, kwargs, **_options):
        cell = {key: kwargs[key] for key in ("variant_id", "density", "seed", "layout")}
        cell["architecture"] = kwargs["architecture_name"]
        calls.append(cell["density"])
        metric = {**cell, "wall_seconds": 0.1}
        decision = {**cell, "case_id": f"case-{cell['density']}"}
        manifest = {**cell, "status": "completed", "wall_seconds": 0.1}
        return ((metric, [decision], cell, [], [], manifest, []),
                {"peak_working_set_bytes": 1000})

    monkeypatch.setattr(runner, "run_with_timeout", fake_run)
    return archive, tmp_path / "output", memory, calls


def test_research_stage_requires_explicit_positive_batch_limit(tmp_path):
    archive = tmp_path / "archive.json"
    archive.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="max-cells"):
        runner.run_stage("primary", archive, tmp_path / "out")
    with pytest.raises(ValueError, match="max-cells"):
        runner.run_stage("primary", archive, tmp_path / "out", max_cells=0)


def test_batch_pause_resume_and_finish_preserve_completed_cells(monkeypatch, tmp_path):
    archive, output, _memory, calls = _mocked_campaign(monkeypatch, tmp_path)
    first = runner.run_stage("primary", archive, output, max_cells=2)
    assert first["status"] == "paused"
    assert first["completed_cells"] == 2
    assert calls == [20, 40]
    saved = runner.load_rows(output / "primary" / "RUN_MANIFEST.csv")
    assert [int(row["density"]) for row in saved] == [20, 40]

    second = runner.run_stage("primary", archive, output, max_cells=2, resume=True)
    assert second["status"] == "stage_completed"
    assert second["completed_cells"] == second["expected_cells"] == 3
    assert calls == [20, 40, 60]
    assert [int(row["density"]) for row in runner.load_rows(output / "primary" / "RUN_MANIFEST.csv")] == [20, 40, 60]


def test_low_memory_pauses_without_losing_checkpoint(monkeypatch, tmp_path):
    archive, output, memory, calls = _mocked_campaign(monkeypatch, tmp_path)
    runner.run_stage("primary", archive, output, max_cells=1)
    memory["free"] = 2 * 1024**3 - 1
    blocked = runner.run_stage("primary", archive, output, max_cells=2, resume=True)
    assert blocked["status"] == "paused"
    assert "memory" in blocked["resource_blocker"].lower()
    assert blocked["completed_cells"] == 1
    assert calls == [20]
    assert len(runner.load_rows(output / "primary" / "RUN_MANIFEST.csv")) == 1


def test_resume_rejects_changed_trace_manifest(monkeypatch, tmp_path):
    archive, output, _memory, calls = _mocked_campaign(monkeypatch, tmp_path)
    runner.run_stage("primary", archive, output, max_cells=1)
    archive.write_text(archive.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(RuntimeError, match="archive_manifest_sha256"):
        runner.run_stage("primary", archive, output, max_cells=1, resume=True)
    assert calls == [20]


@pytest.mark.parametrize("field", ["source_sha256", "effective_baseline_sha256"])
def test_resume_rejects_changed_source_or_config_hash(monkeypatch, tmp_path, field):
    archive, output, _memory, calls = _mocked_campaign(monkeypatch, tmp_path)
    runner.run_stage("primary", archive, output, max_cells=1)
    context_path = output / "primary" / "RUN_CONTEXT.json"
    saved = json.loads(context_path.read_text(encoding="utf-8"))
    saved[field] = "changed"
    context_path.write_text(json.dumps(saved), encoding="utf-8")
    with pytest.raises(RuntimeError, match=field):
        runner.run_stage("primary", archive, output, max_cells=1, resume=True)
    assert calls == [20]


def test_cli_requires_positive_batch_limit_and_passes_resume(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(runner, "run_stage", lambda *args, **kwargs: calls.append(kwargs) or {"status": "paused"})
    monkeypatch.setattr(sys, "argv", ["runner", "--stage", "primary", "--archive-manifest", "archive.json"])
    with pytest.raises(SystemExit) as missing:
        runner.main()
    assert missing.value.code == 2
    monkeypatch.setattr(sys, "argv", ["runner", "--stage", "primary", "--archive-manifest", "archive.json",
                                          "--max-cells", "0"])
    with pytest.raises(SystemExit) as invalid:
        runner.main()
    assert invalid.value.code == 2
    monkeypatch.setattr(sys, "argv", ["runner", "--stage", "primary", "--archive-manifest", "archive.json",
                                          "--max-cells", "10", "--resume"])
    runner.main()
    assert calls == [{"profile": runner.PRIMARY_PROFILE, "resume": True, "max_cells": 10}]
    assert '"status": "paused"' in capsys.readouterr().out


def test_physical_memory_gate_uses_inclusive_two_gib_threshold(monkeypatch):
    monkeypatch.setattr(runner, "available_physical_memory_bytes", lambda: 2 * 1024**3)
    assert runner.enforce_physical_memory_budget() == 2 * 1024**3
    monkeypatch.setattr(runner, "available_physical_memory_bytes", lambda: 2 * 1024**3 - 1)
    with pytest.raises(runner.InsufficientPhysicalMemory, match="physical memory blocker"):
        runner.enforce_physical_memory_budget()
