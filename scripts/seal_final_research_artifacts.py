"""Seal final reports and update compact status after postprocessing."""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_rsu8_hrw_campaign"
DOCS = ROOT / "docs" / "final_research"
sys.path.insert(0, str(ROOT / "scripts"))
from final_baseline_pilot import available_memory_bytes  # noqa: E402


def write_json(path, data):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(path)


def main():
    provenance_path = OUT / "FINAL_PROVENANCE_MANIFEST.json"
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    for name in ("VPUFT_Final_Chapter5_AR.docx", "VPUFT_Final_Chapter5_AR.pdf", "VPUFT_Final_Chapter5_AR_print.html", "VPUFT_Final_Seminar.pptx"):
        path = DOCS / name
        if not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Missing final artifact {path}")
        provenance.setdefault("deliverables", {})[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    provenance["office_builder_script_sha256"] = hashlib.sha256((ROOT / "scripts" / "build_final_office_artifacts.py").read_bytes()).hexdigest()
    provenance["seal_script_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    provenance["sealed_at_utc"] = datetime.now(timezone.utc).isoformat()
    write_json(provenance_path, provenance)

    status_path = OUT / "RUN_STATUS.json"
    status = json.loads(status_path.read_text(encoding="utf-8"))
    if status["completed_verified_cells"] != 582 or status["pending_cells"] != 0 or status["failed_cells"] != 0:
        raise ValueError("Campaign completion status changed unexpectedly")
    status["current_phase"] = "Final scientific analysis and reporting audit"
    status["last_progress_timestamp_utc"] = datetime.now(timezone.utc).isoformat()
    status["next_required_action"] = "Run final completion audit; review metrics not recoverable from saved aggregate outputs"
    status["exact_safe_resume_command"] = "& 'C:\\Users\\reemg\\OneDrive\\Desktop\\master\\6\\v10\\.venv\\Scripts\\python.exe' scripts/audit_final_research_completion.py"
    status["resource_state"] = {"available_ram_bytes": available_memory_bytes(), "free_disk_bytes": shutil.disk_usage(OUT).free, "required_ram_bytes": 2147483648, "required_free_disk_bytes": 20000000000, "measured_at_utc": datetime.now(timezone.utc).isoformat(), "environment_identifier": "local-windows", "cell_resource_gate_passed": None}
    write_json(status_path, status)
    print("PASS: final artifact hashes sealed; run status updated without touching cells")


if __name__ == "__main__":
    main()
