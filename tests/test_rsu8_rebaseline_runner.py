from dataclasses import replace
import gzip
import hashlib
from pathlib import Path

import pytest

from scripts.rsu8_rebaseline_harness import build_stage_cells, build_sensitivity_configs


@pytest.mark.parametrize(
    ("stage", "expected"),
    [
        ("pilot", 16),
        ("primary_remaining", 184),
        ("sensitivity_pilot", 48),
        ("sensitivity_remaining", 48),
        ("ablation_pilot", 16),
        ("ablation_remaining", 16),
    ],
)
def test_stage_cell_counts_are_bounded_and_nonduplicating(stage, expected):
    cells = build_stage_cells(stage)
    assert len(cells) == expected
    assert len({tuple(cell.values()) for cell in cells}) == expected


def test_sensitivity_configs_change_only_preregistered_factor():
    from vpuft.config import load_config

    root = Path(__file__).resolve().parents[1]
    base = load_config(root / "results/urban_roundabout_campaign_corrected_final/effective_config.json")
    variants = build_sensitivity_configs(base)
    assert set(variants) == {
        "freshness_12s", "freshness_30s", "position_sources_1",
        "position_sources_3", "pdr_0.95", "pdr_1.00",
    }
    assert variants["freshness_12s"].network == base.network
    assert variants["freshness_30s"].policies["position_offset"].required_sources == 2
    assert variants["position_sources_1"].network == base.network
    assert variants["position_sources_3"].policies["position_offset"].freshness_window_seconds == 15.0
    assert variants["pdr_0.95"].policies == base.policies
    assert variants["pdr_1.00"].network.packet_delivery_ratio == 1.0


def test_verified_gzip_archive_preserves_exact_source_bytes(tmp_path):
    from scripts.run_rsu8_rebaseline import gzip_verify_file

    source = tmp_path / "trace.csv"
    source.write_bytes((b"seed,case,message\n710001,c1,m1\n" * 100))
    original = hashlib.sha256(source.read_bytes()).hexdigest()
    record = gzip_verify_file(source, remove_source=False)
    archived = Path(record["archive_path"])
    assert archived.exists()
    assert hashlib.sha256(gzip.decompress(archived.read_bytes())).hexdigest() == original
    assert record["source_sha256"] == original
    assert source.exists()


def test_verified_gzip_rejects_existing_archive_without_overwrite(tmp_path):
    from scripts.run_rsu8_rebaseline import gzip_verify_file

    source = tmp_path / "trace.jsonl"
    source.write_text("{}\n", encoding="utf-8")
    archive = Path(str(source) + ".gz")
    archive.write_bytes(b"do-not-overwrite")
    with pytest.raises(FileExistsError):
        gzip_verify_file(source)
    assert archive.read_bytes() == b"do-not-overwrite"


def test_frozen_dataset_a_and_b_hashes_match_preservation_manifest():
    from scripts.run_rsu8_rebaseline import verify_frozen_hashes

    hashes = verify_frozen_hashes()
    assert hashes["results/urban_roundabout_campaign_corrected_final/combined/density_decisions.csv"]
    assert hashes["results/urban_roundabout_campaign/combined/density_decisions.csv"]


def test_independent_method_b_recomputation_keeps_first_revocation_and_excludes_later_windows():
    from scripts.validate_rsu8_rebaseline import recompute_method_b

    rows = [
        {"case_id": "case-urban_roundabout-710001-veh_1-w0000", "vehicle_id": "veh_1",
         "seed": 710001, "architecture": "C100", "density": 20,
         "ground_truth_malicious": 1, "committed": 0, "new_state": "trusted"},
        {"case_id": "case-urban_roundabout-710001-veh_1-w0001", "vehicle_id": "veh_1",
         "seed": 710001, "architecture": "C100", "density": 20,
         "ground_truth_malicious": 1, "committed": 1, "new_state": "revoked"},
        {"case_id": "case-urban_roundabout-710001-veh_1-w0002", "vehicle_id": "veh_1",
         "seed": 710001, "architecture": "C100", "density": 20,
         "ground_truth_malicious": 1, "committed": 0, "new_state": "revoked"},
        {"case_id": "case-urban_roundabout-710001-veh_1-w0003", "vehicle_id": "veh_1",
         "seed": 710001, "architecture": "C100", "density": 20,
         "ground_truth_malicious": 0, "committed": 0, "new_state": "revoked"},
    ]
    result = recompute_method_b(rows)
    assert (result["TP"], result["FP"], result["TN"], result["FN"]) == (1, 0, 0, 1)
    assert result["eligible_windows"] == 2
    assert result["terminal_excluded_windows"] == 2
