"""Audit the final corrected HRW-PS composite without rerunning experiments."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_hrw_ps_closure_v1"
DOCS = ROOT / "docs" / "final_research"
OLD = ROOT / "results" / "final_rsu8_hrw_campaign"
BRANCH = "research/final-rsu8-hrw-primary-standby"


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def rows(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--remote-synced", action="store_true")
    args = parser.parse_args()
    checks = []

    def check(name: str, condition: bool, evidence: str, note: str = "") -> None:
        checks.append({"requirement": name, "status": "PASS" if condition else "FAIL",
                       "evidence": evidence, "note": note})

    provenance = json.loads((OUT / "FINAL_PROVENANCE_MANIFEST.json").read_text(encoding="utf-8"))
    verification = json.loads((OUT / "FINAL_CELL_VERIFICATION.json").read_text(encoding="utf-8"))
    validation = json.loads((OUT / "FINAL_VALIDATION_REPORT.json").read_text(encoding="utf-8"))
    status = json.loads((OUT / "RUN_STATUS.json").read_text(encoding="utf-8"))
    composite = rows(OUT / "RUN_MANIFEST_COMPOSITE.csv")
    metrics = rows(OUT / "FINAL_METRICS_BY_SEED.csv")
    events = rows(OUT / "FINAL_RECOVERY_EVENT_METRICS.csv")
    activations = rows(OUT / "FINAL_RECOVERY_ACTIVATIONS.csv")
    check("Original Dataset C preserved", sha(OLD / "RUN_MANIFEST.csv") ==
          provenance["source_manifests"]["original_dataset_c"] and
          json.loads((OLD / "FINAL_CELL_VERIFICATION.json").read_text(encoding="utf-8"))["status"] == "PASS",
          "original RUN_MANIFEST.csv; FINAL_CELL_VERIFICATION.json")
    dataset_b = subprocess.run(["git", "diff", "--quiet", "3066e2d", "--",
                                "results/urban_roundabout_campaign_corrected_final"],
                               cwd=ROOT, check=False).returncode == 0
    check("Dataset B unchanged", dataset_b, "git diff 3066e2d -- Dataset B result path")
    diag = rows(ROOT / "results" / "hrw_ps_recovery_diagnostic_v2" / "RUN_MANIFEST.csv")
    check("16 corrected diagnostic cells preserved", len(diag) == 16 and
          all(r["status"] == "completed_verified" for r in diag) and
          sha(ROOT / "results" / "hrw_ps_recovery_diagnostic_v2" / "RUN_MANIFEST.csv") ==
          provenance["source_manifests"]["corrected_diagnostic"],
          "diagnostic RUN_MANIFEST.csv")
    check("258 final A2 cells verified", status["completed_verified_cells"] == 258 and
          status["pending_cells"] == 0 and not (OUT / "CAMPAIGN.lock").exists() and
          sum(r["architecture"] == "A2" for r in composite) == 258,
          "RUN_STATUS.json; RUN_MANIFEST_COMPOSITE.csv")
    check("582-position composite provenance", verification["status"] == "PASS" and
          sha(OUT / "RUN_MANIFEST_COMPOSITE.csv") == verification["run_manifest_sha256"] and
          Counter(r["architecture"] for r in composite) == {"A0": 170, "A1": 154, "A2": 258},
          "FINAL_CELL_VERIFICATION.json; RUN_MANIFEST_COMPOSITE.csv")
    stages = {"primary": 150, "fault": 48, "freshness": 48, "required_sources": 48,
              "pdr": 48, "margin": 96, "recovery_timeout": 64, "weights": 80}
    check("All six sensitivities and 96 margin positions", Counter(r["stage"] for r in composite) == stages and
          len(rows(OUT / "FINAL_SENSITIVITY_SUMMARY.csv")) == 384 and
          len(rows(OUT / "FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv")) == 3840,
          "RUN_MANIFEST_COMPOSITE.csv; FINAL_SENSITIVITY_SUMMARY.csv; FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv")
    check("C8, source commits, trace/config identity", all(r["layout"] == "C8" and
          r["code_commit"] == ("fb3f752f87c3876143665126cece7097cc4a649c" if
                                r["architecture"] == "A2" else
                                "96e874db0b5f0d9e091d8e22e54541ed7cda8e20") and
          len(r["trace_hash"]) == 64 and len(r["effective_config_hash"]) == 64
          for r in composite), "RUN_MANIFEST_COMPOSITE.csv; FINAL_CELL_VERIFICATION.json")
    invariant_text = (DOCS / "RSU8_INVARIANTS_REPORT.md").read_text(encoding="utf-8")
    baseline_text = (DOCS / "BASELINE_EQUIVALENCE_REPORT.md").read_text(encoding="utf-8")
    layout = json.loads((ROOT / "configs" / "final_rsu8" / "rsus_c8.json").read_text(encoding="utf-8"))
    check("Five validators and QB=4/5 frozen", len(layout) == 8 and
          [r["id"] for r in layout[:5]] == [f"rsu-{i}" for i in range(1, 6)] and
          "explicit `q=4`" in invariant_text and "five writable replicas" in invariant_text and
          "Gate status: PASS" in baseline_text and validation["trace_matched_paired_cells"],
          "rsus_c8.json; RSU8_INVARIANTS_REPORT.md; BASELINE_EQUIVALENCE_REPORT.md")
    check("Reference A0/A1 metrics identical", validation["reference_rows_reused"] == 324 and
          validation["reference_field_mismatches"] == 0 and
          validation["reference_common_fields_compared"] == 55,
          "FINAL_REFERENCE_EQUIVALENCE_REPORT.md; FINAL_VALIDATION_REPORT.json")
    check("Pilot security and instrumentation gates", all(
          json.loads((OUT / name).read_text(encoding="utf-8"))["status"] == "PASS"
          for name in ("PILOT_GATE.json", "INSTRUMENTATION_CONTROL.json")),
          "PILOT_GATE.json; INSTRUMENTATION_CONTROL.json")
    check("Method B and communication accounting", validation["method_b_recomputed_per_cell"] and
          validation["message_and_byte_accounting_per_cell"] and len(metrics) == 582,
          "FINAL_VALIDATION_REPORT.json; FINAL_METRICS_BY_SEED.csv")
    check("No recorded safety violation", all(int(float(r["safety_violations"])) == 0 for r in metrics),
          "FINAL_METRICS_BY_SEED.csv")
    primary = [r for r in metrics if r["stage"] == "primary"]
    comm = rows(OUT / "FINAL_COMMUNICATION_BREAKDOWN.csv")
    check("No election or normal status queries", not any(
          r["architecture"] == "A2" and r["stage"] == "primary" and
          r["message_type"] in {"HRW_STATUS_QUERY", "HRW_STATUS_RESPONSE",
                                "COORDINATOR_ELECTION", "COORDINATOR_ANNOUNCEMENT"}
          for r in comm), "FINAL_COMMUNICATION_BREAKDOWN.csv")
    check("Recovery and duplicate event metrics", len(events) == 258 and len(activations) == 5285 and
          sum(r["outcome_precedes_activation"] == "True" for r in activations) == 3 and
          all(r["outcome_latency_seconds"] in ("", None) or
              float(r["outcome_latency_seconds"]) >= 0 for r in activations),
          "FINAL_RECOVERY_EVENT_METRICS.csv; FINAL_RECOVERY_ACTIVATIONS.csv",
          "Three post-finalization false activations have undefined latency")
    check("Fixed Opportunity from saved traces", validation["fixed_opportunities_raw_trace_cells"] == 582 and
          len(rows(OUT / "FINAL_FIXED_OPPORTUNITIES.csv")) == 582,
          "FINAL_FIXED_OPPORTUNITIES.csv; FINAL_VALIDATION_REPORT.json")
    check("Archive backup hash and sample recovery", validation["raw_backup_sha256_verified"] and
          json.loads((OUT / "RAW_OUTPUT_BACKUP.json").read_text(encoding="utf-8"))["verification"]["sample_extracted_and_matched_original_sha256"],
          "RAW_OUTPUT_BACKUP.json; FINAL_VALIDATION_REPORT.json",
          "Remote OneDrive synchronization remains unverified")
    historical = DOCS / "historical_dataset_c_v1" / "ARCHIVE_MANIFEST.json"
    archive_manifest = json.loads(historical.read_text(encoding="utf-8"))
    check("Historical final reports recoverable", len(archive_manifest["reports"]) == 10 and
          all(sha(ROOT / entry["path"]) == entry["sha256"] for entry in archive_manifest["reports"]),
          "historical_dataset_c_v1/ARCHIVE_MANIFEST.json")
    check("Final compact artifact hashes", all(sha(OUT / name) == digest for name, digest in
          provenance["artifacts"].items()), "FINAL_PROVENANCE_MANIFEST.json")
    check("Final report and Office hashes", all(sha(DOCS / name) == digest for name, digest in
          provenance["deliverables"].items()) and
          zipfile.is_zipfile(DOCS / "VPUFT_Final_Chapter5_AR.docx") and
          zipfile.is_zipfile(DOCS / "VPUFT_Final_Seminar.pptx") and
          (DOCS / "VPUFT_Final_Chapter5_AR.pdf").read_bytes().startswith(b"%PDF"),
          "FINAL_PROVENANCE_MANIFEST.json; HTML, DOCX, PDF, PPTX")
    check("Current branch is approved research branch", subprocess.check_output(
          ["git", "branch", "--show-current"], cwd=ROOT, text=True).strip() == BRANCH,
          "git branch --show-current")
    if args.remote_synced:
        local = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                        text=True).strip()
        remote = subprocess.check_output(["git", "ls-remote", "origin", BRANCH],
                                         cwd=ROOT, text=True).split()[0]
        checks.append({"requirement": "GitHub research branch synchronized",
                       "status": "PASS" if local == remote else "FAIL",
                       "evidence": "git rev-parse HEAD; git ls-remote origin",
                       "note": f"local={local}; remote={remote}"})
    else:
        checks.append({"requirement": "GitHub research branch synchronized",
                       "status": "BLOCKED", "evidence": "Final push pending",
                       "note": "Run this audit with --remote-synced after the first push"})
    count = Counter(r["status"] for r in checks)
    result = {"status": "PASS" if count["FAIL"] == 0 and count["BLOCKED"] == 0 else
              "FAIL" if count["FAIL"] else "BLOCKED", "counts": dict(count),
              "checks": checks, "generated_at_utc": datetime.now(timezone.utc).isoformat(),
              "scientific_code_commit": "fb3f752f87c3876143665126cece7097cc4a649c"}
    path = OUT / "FINAL_COMPLETION_AUDIT.json"
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(result, ensure_ascii=False, indent=2,
                                    sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)
    print(json.dumps({"status": result["status"], "counts": result["counts"]}))
    if count["FAIL"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
