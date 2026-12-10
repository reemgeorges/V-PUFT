import json
from pathlib import Path

import pytest


TRACE_MANIFEST = Path("results/final_rsu8_hrw_campaign/TRACE_MANIFEST.json")


@pytest.mark.slow
def test_isolated_c8_baseline_pilot_writes_complete_provenance(tmp_path):
    from scripts.final_baseline_pilot import available_memory_bytes, run_pilot

    if available_memory_bytes() < 2 * 1024**3:
        pytest.skip("2 GiB pre-cell RAM gate is not met")
    record = json.loads(TRACE_MANIFEST.read_text(encoding="utf-8"))["traces"][0]
    if not Path(record["path"]).exists():
        pytest.skip("archived C8 trace unavailable")
    output = tmp_path / "pilot"
    run_pilot(TRACE_MANIFEST, 20, 710001, "A1", output, timeout_seconds=900)
    metrics = json.loads((output / "metrics.json").read_text(encoding="utf-8"))
    context = json.loads((output / "RUN_CONTEXT.json").read_text(encoding="utf-8"))
    assert metrics["TP"] + metrics["FP"] + metrics["TN"] + metrics["FN"] > 0
    assert context["architecture"] == "A1"
    assert context["layout"] == "C8"
    assert context["density"] == 20 and context["seed"] == 710001
    assert context["trace_hash"] == record["trace_hash"]
    assert (output / "decisions.json").is_file()
    assert (output / "evidence.json").is_file()
    assert (output / "consensus.json").is_file()
    assert (output / "messages.json").is_file()


def test_pilot_refuses_low_memory_without_starting_a_cell(tmp_path, monkeypatch):
    import scripts.final_baseline_pilot as pilot

    monkeypatch.setattr(pilot, "available_memory_bytes", lambda: pilot.MIN_RAM - 1)
    output = tmp_path / "pilot"
    with pytest.raises(RuntimeError, match="RAM gate"):
        pilot.run_pilot(TRACE_MANIFEST, 20, 710001, "A1", output)
    assert not output.exists()
