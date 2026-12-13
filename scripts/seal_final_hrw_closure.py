"""Seal compact final reports and provenance after scientific postprocessing."""
from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_hrw_ps_closure_v1"
DOCS = ROOT / "docs" / "final_research"
OLD = ROOT / "results" / "final_rsu8_hrw_campaign"


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def write_json(path: Path, value: dict) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2,
                                    sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def main() -> None:
    verification = json.loads((OUT / "FINAL_CELL_VERIFICATION.json").read_text(encoding="utf-8"))
    validation = json.loads((OUT / "FINAL_VALIDATION_REPORT.json").read_text(encoding="utf-8"))
    if verification["status"] != "PASS" or validation["status"] != "PASS":
        raise ValueError("Cell or scientific analysis verification not PASS")
    if sha(OUT / "RUN_MANIFEST_COMPOSITE.csv") != verification["run_manifest_sha256"]:
        raise ValueError("Composite manifest changed after verification")
    rows = read_csv(OUT / "RUN_MANIFEST_COMPOSITE.csv")
    if len(rows) != 582 or Counter(r["architecture"] for r in rows) != {
            "A0": 170, "A1": 154, "A2": 258}:
        raise ValueError("Composite architecture counts changed")
    new_events = read_csv(OUT / "FINAL_RECOVERY_EVENT_METRICS.csv")
    activations = read_csv(OUT / "FINAL_RECOVERY_ACTIVATIONS.csv")
    if len(new_events) != 258 or len(activations) != 5285:
        raise ValueError("Recovery event coverage changed")
    early = sum(r["outcome_precedes_activation"] == "True" for r in activations)
    if early != 3 or any(float(r["outcome_latency_seconds"]) < 0 for r in activations
                         if r["outcome_latency_seconds"] not in ("", None)):
        raise ValueError("Invalid final recovery-latency handling")
    backup = json.loads((OUT / "RAW_OUTPUT_BACKUP.json").read_text(encoding="utf-8"))
    archive = Path(backup["archive_path"])
    if not archive.is_file() or sha(archive) != backup["archive_sha256"]:
        raise ValueError("Raw result backup hash mismatch")
    old_rows = {r["cell_id"]: r for r in read_csv(OLD / "FINAL_METRICS_BY_SEED.csv")
                if r["architecture"] in ("A0", "A1")}
    final_rows = {r["cell_id"]: r for r in read_csv(OUT / "FINAL_METRICS_BY_SEED.csv")
                  if r["architecture"] in ("A0", "A1")}
    if set(old_rows) != set(final_rows) or len(old_rows) != 324:
        raise ValueError("Historical control rows missing")
    fields = set(next(iter(old_rows.values()))) & set(next(iter(final_rows.values())))
    if any(old_rows[ident][field] != final_rows[ident][field]
           for ident in old_rows for field in fields):
        raise ValueError("Historical control metric changed")
    validation.update({
        "final_a2_verified_cells": 258,
        "reference_rows_reused": 324,
        "reference_common_fields_compared": len(fields),
        "reference_field_mismatches": 0,
        "recovery_activation_rows": len(activations),
        "recovery_collection_successes": sum(r["recovery_success"] == "True"
                                              for r in activations),
        "normal_false_activations_after_finalization": early,
        "negative_latency_values_in_reported_activation_csv": 0,
        "raw_backup_sha256_verified": True,
        "raw_backup_remote_sync_verified": False,
        "source_campaigns": {"A0_A1": "final-rsu8-hrw-ps-dataset-c-v1",
                             "A2": "final-hrw-ps-closure-v1"},
    })
    write_json(OUT / "FINAL_VALIDATION_REPORT.json", validation)
    provenance = json.loads((OUT / "FINAL_PROVENANCE_MANIFEST.json").read_text(encoding="utf-8"))
    provenance["source_manifests"] = {
        "original_dataset_c": sha(OLD / "RUN_MANIFEST.csv"),
        "corrected_diagnostic": sha(ROOT / "results" / "hrw_ps_recovery_diagnostic_v2" / "RUN_MANIFEST.csv"),
        "final_a2": sha(OUT / "RUN_MANIFEST.csv"),
        "composite": sha(OUT / "RUN_MANIFEST_COMPOSITE.csv"),
    }
    provenance["raw_backup"] = {"path": str(archive), "sha256": backup["archive_sha256"],
                                 "size_bytes": archive.stat().st_size,
                                 "remote_sync_verified": False}
    provenance["definitions"]["recovery_success"] = (
        "Per activation: collection completed, all requested source/attestation IDs returned, and no recorded request/response failure; distinct from QE and committed revocation")
    provenance["definitions"]["recovery_latency"] = (
        "Outcome time minus activation time for nonnegative recorded intervals; three normal false activations after prior finalization have undefined outcome latency")
    provenance["definitions"]["duplicate_arrival_rate"] = (
        "Repeated case/AttestationID evidence arrivals before deduplication divided by all arrivals, final A2 only")
    provenance["definitions"]["duplicate_processing_rate"] = (
        "Rejected duplicate processing attempts divided by all processing attempts, final A2 only; historical A0/A1 event rates unavailable")
    provenance["analysis_scripts"] = {name: sha(ROOT / "scripts" / name) for name in (
        "build_final_hrw_composite.py", "analyze_final_hrw_closure.py",
        "analyze_final_hrw_opportunities.py", "finalize_final_hrw_analysis.py",
        "analyze_final_hrw_margin_pathways.py", "analyze_final_hrw_events.py",
        "build_final_hrw_reports.py", "build_final_hrw_office.py",
        "archive_original_dataset_c_reports.py", "audit_final_hrw_closure.py")}
    output_names = [p.name for p in OUT.iterdir() if p.is_file() and
                    (p.name.startswith("FINAL_") or p.name in {
                        "RUN_MANIFEST.csv", "RUN_MANIFEST_COMPOSITE.csv", "RUN_STATUS.json",
                        "CAMPAIGN_SPEC.json", "TRACE_MANIFEST.json", "RAW_OUTPUT_BACKUP.json",
                        "PILOT_GATE.json", "INSTRUMENTATION_CONTROL.json"}) and
                    p.name not in {"FINAL_PROVENANCE_MANIFEST.json", "FINAL_COMPLETION_AUDIT.json"}]
    provenance["artifacts"] = {name: sha(OUT / name) for name in sorted(output_names)}
    doc_names = [
        "VPUFT_Final_Research_Report.html", "VPUFT_Final_Methodology_AR.md",
        "VPUFT_Final_Methodology_EN.md", "VPUFT_Final_Chapter5_AR.md",
        "VPUFT_Final_Chapter5_AR.docx", "VPUFT_Final_Chapter5_AR.pdf",
        "VPUFT_Final_Chapter5_AR_print.html", "VPUFT_Final_Seminar.pptx",
        "COMMITTEE_RESPONSE_MATRIX.md", "CLAIMS_AND_LIMITATIONS.md",
        "FINAL_REFERENCE_EQUIVALENCE_REPORT.md", "PRACTICAL_CLOSURE_REPORT_AR.md",
    ]
    provenance["deliverables"] = {name: sha(DOCS / name) for name in doc_names}
    provenance["generated_at_utc"] = datetime.now(timezone.utc).isoformat()
    provenance["seal_script_sha256"] = sha(Path(__file__))
    write_json(OUT / "FINAL_PROVENANCE_MANIFEST.json", provenance)
    print(json.dumps({"status": "PASS", "artifact_hashes": len(output_names),
                      "deliverable_hashes": len(doc_names), "reference_fields": len(fields),
                      "activations": len(activations), "undefined_latency_activations": early}))


if __name__ == "__main__":
    main()
