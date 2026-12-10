import json
from pathlib import Path

import pytest


MANIFEST = Path("results/final_rsu8_hrw_campaign/TRACE_MANIFEST.json")


@pytest.mark.skipif(not MANIFEST.exists(), reason="local C8 manifest unavailable")
def test_verified_c8_trace_loads_only_matching_seed_and_sensors():
    from vpuft.final_trace import load_verified_c8_events

    record = json.loads(MANIFEST.read_text(encoding="utf-8"))["traces"][0]
    if not Path(record["path"]).exists():
        pytest.skip("local raw C8 trace unavailable")
    events, trace_hash = load_verified_c8_events(MANIFEST, 20, 710001)
    assert events
    assert {event.seed for event in events} == {710001}
    assert trace_hash == record["trace_hash"]
    assert {event.detected_by for event in events} >= {"rsu-7", "rsu-8"}


@pytest.mark.skipif(not MANIFEST.exists(), reason="local C8 manifest unavailable")
def test_trace_loader_rejects_wrong_hash_before_replay(tmp_path):
    from vpuft.final_trace import load_verified_c8_events

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if not Path(manifest["traces"][0]["path"]).exists():
        pytest.skip("local raw C8 trace unavailable")
    manifest["traces"][0]["input_source_sha256"]["shared_detection_trace.jsonl.gz"] = "0" * 64
    altered = tmp_path / "TRACE_MANIFEST.json"
    altered.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="hash mismatch"):
        load_verified_c8_events(altered, 20, 710001)


@pytest.mark.skipif(not MANIFEST.exists(), reason="local C8 manifest unavailable")
def test_paired_c6_case_times_are_verified_for_reference_random_draws():
    from vpuft.final_trace import load_verified_paired_c6_case_times

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if not Path(manifest["source_manifest"]).exists():
        pytest.skip("historical paired C6 trace unavailable")
    times = load_verified_paired_c6_case_times(MANIFEST, 20, 710001)
    assert times
    assert all(case_id.startswith("case-urban_roundabout-710001-") for case_id in times)
    assert all(opened >= 0 for opened in times.values())
