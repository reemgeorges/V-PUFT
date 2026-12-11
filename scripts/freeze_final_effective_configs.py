"""Write the preregistered Dataset C effective-configuration hash catalog."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.run_final_campaign import _effective_hash, _load_rows, _validate_matrix  # noqa: E402


def main() -> int:
    rows = _load_rows()
    _validate_matrix(rows)
    catalog = {}
    for row in rows:
        key = "|".join((row["architecture"], row["fault_profile"],
                        row["sensitivity_factor"] or "baseline",
                        row["sensitivity_level"]))
        value = _effective_hash(row)
        if key in catalog and catalog[key] != value:
            raise RuntimeError("Matching factor levels produced different effective configurations")
        catalog[key] = value
    output = {
        "status": "frozen_before_dataset_c",
        "campaign_id": "final-rsu8-hrw-ps-dataset-c-v1",
        "reference_delivery_timeout_seconds": 0.094,
        "reference_progress_timeout_seconds": 0.144,
        "configuration_hash_algorithm":
            "SHA256(canonical_JSON({research_config,coordinator_settings}))",
        "unique_effective_configurations": len(set(catalog.values())),
        "cell_configurations": dict(sorted(catalog.items())),
    }
    target = ROOT / "results/final_rsu8_hrw_campaign/EFFECTIVE_CONFIGS.json"
    target.write_text(json.dumps(output, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"catalog_entries": len(catalog),
                      "unique_hashes": output["unique_effective_configurations"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
