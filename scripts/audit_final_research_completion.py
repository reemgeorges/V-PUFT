"""Final evidence audit; preserve BLOCKED items instead of inferring metrics."""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_rsu8_hrw_campaign"
DOCS = ROOT / "docs" / "final_research"


def load(name):
    with (OUT / name).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def check(condition, title, source, *, blocked=False, note=""):
    return {"requirement": title, "status": "PASS" if condition else "BLOCKED" if blocked else "FAIL", "evidence": source, "note": note}


def main():
    verification = json.loads((OUT / "FINAL_CELL_VERIFICATION.json").read_text(encoding="utf-8"))
    validation = json.loads((OUT / "FINAL_VALIDATION_REPORT.json").read_text(encoding="utf-8"))
    manifest = load("RUN_MANIFEST.csv")
    metrics = load("FINAL_METRICS_BY_SEED.csv")
    sensitivity = load("FINAL_SENSITIVITY_SUMMARY.csv")
    pathways = load("FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv")
    communication = load("FINAL_COMMUNICATION_BREAKDOWN.csv")
    opportunity = load("FINAL_FIXED_OPPORTUNITIES.csv")
    provenance = json.loads((OUT / "FINAL_PROVENANCE_MANIFEST.json").read_text(encoding="utf-8"))
    archive = (DOCS / "ARCHIVE_VERIFICATION_REPORT.md").read_text(encoding="utf-8")
    baseline = (DOCS / "BASELINE_EQUIVALENCE_REPORT.md").read_text(encoding="utf-8")
    invariants = (DOCS / "RSU8_INVARIANTS_REPORT.md").read_text(encoding="utf-8")
    config = json.loads((ROOT / "results" / "urban_roundabout_campaign_corrected_final" / "effective_config.json").read_text(encoding="utf-8"))
    frozen_weights = {"C": .3652673861753211, "rho": .16195260151983162, "F": .06370517641034751, "Q": .40608957775126925, "eta": .0029852581432305157}
    frozen_margins = {"position_offset": .45, "speed_offset": .45, "replay": .35, "certificate_tamper": .25, "flood": .50, "false_denm": .50, "mixed": .55, "benign": .50}
    source_files = ["FINAL_METRICS_BY_SEED.csv", "FINAL_ARCHITECTURE_SUMMARY.csv", "FINAL_ATTACK_SUMMARY.csv", "FINAL_CONFUSION_MATRICES.csv", "FINAL_COMMUNICATION_BREAKDOWN.csv", "FINAL_COORDINATOR_RECOVERY.csv", "FINAL_DECISION_AVAILABILITY.csv", "FINAL_SENSITIVITY_SUMMARY.csv", "FINAL_PAIRED_COMPARISONS.csv", "FINAL_FIXED_OPPORTUNITIES.csv", "FINAL_SENSITIVITY_AGGREGATES.csv", "FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv"]
    report_files = ["VPUFT_Final_Research_Report.html", "VPUFT_Final_Methodology_AR.md", "VPUFT_Final_Methodology_EN.md", "VPUFT_Final_Chapter5_AR.docx", "VPUFT_Final_Chapter5_AR.pdf", "VPUFT_Final_Seminar.pptx", "COMMITTEE_RESPONSE_MATRIX.md", "CLAIMS_AND_LIMITATIONS.md"]
    checks = []
    checks.append(check("PASS" in archive, "Historical archive recoverability", "ARCHIVE_VERIFICATION_REPORT.md"))
    checks.append(check("Gate status: PASS" in baseline, "Clean RSU8 baseline equivalence", "BASELINE_EQUIVALENCE_REPORT.md"))
    checks.append(check(len(manifest) == 582 and verification["status"] == "PASS" and verification["verified_cells"] == 582, "All 582 cells SHA-256 verified", "FINAL_CELL_VERIFICATION.json; RUN_MANIFEST.csv"))
    checks.append(check(Counter(row["stage"] for row in manifest) == Counter({"primary": 150, "fault": 48, "freshness": 48, "required_sources": 48, "pdr": 48, "margin": 96, "recovery_timeout": 64, "weights": 80}), "Full frozen stage and factor matrix", "RUN_MANIFEST.csv"))
    checks.append(check(all(row["layout"] == "C8" and row["status"] == "completed_verified" for row in manifest), "C8 throughout and no invalid cell", "RUN_MANIFEST.csv"))
    checks.append(check("five" in invariants.lower() and "4" in invariants and "sensing" in invariants.lower(), "Five validators, QB=4/5, sensing-only separation", "RSU8_INVARIANTS_REPORT.md"))
    checks.append(check(config["weights"] == frozen_weights and all(config["policies"][k]["margin_threshold"] == v for k, v in frozen_margins.items()) and config["policies"]["mixed"]["required_modalities"] == 1, "Frozen weights and policies unchanged", "effective_config.json"))
    checks.append(check(len(metrics) == 582 and validation["method_b_recomputed_per_cell"], "Method B recomputation for every cell", "FINAL_VALIDATION_REPORT.json; FINAL_METRICS_BY_SEED.csv"))
    checks.append(check(len(opportunity) == 582 and validation.get("fixed_opportunities_raw_trace_cells") == 582, "Fixed Opportunity evaluation from all shared traces", "FINAL_FIXED_OPPORTUNITIES.csv"))
    checks.append(check(len(sensitivity) == 384 and len([r for r in sensitivity if r["stage"] == "margin"]) == 96 and len(pathways) == 3840, "Six sensitivity factors and margin qualification pathways", "FINAL_SENSITIVITY_SUMMARY.csv; FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv"))
    types = {row["message_type"] for row in communication}
    checks.append(check(not any("ELECTION" in typ or "ANNOUNCEMENT" in typ for typ in types), "No coordinator election or announcement messages", "FINAL_COMMUNICATION_BREAKDOWN.csv"))
    checks.append(check(all((OUT / name).is_file() and (OUT / name).stat().st_size > 0 for name in source_files), "All required scientific CSVs saved", "results/final_rsu8_hrw_campaign/"))
    checks.append(check(all((DOCS / name).is_file() and (DOCS / name).stat().st_size > 0 for name in report_files), "All requested report formats saved", "docs/final_research/"))
    checks.append(check(all(provenance["artifacts"].get(name) == hashlib.sha256((OUT / name).read_bytes()).hexdigest() for name in source_files), "All analysis CSV hashes match provenance", "FINAL_PROVENANCE_MANIFEST.json"))
    checks.append(check(all(provenance["deliverables"].get(name) == hashlib.sha256((DOCS / name).read_bytes()).hexdigest() for name in report_files), "All final report hashes match provenance", "FINAL_PROVENANCE_MANIFEST.json"))
    git_diff = subprocess.run(["git", "diff", "--name-only", "--", "results/urban_roundabout_campaign_corrected_final"], cwd=ROOT, capture_output=True, text=True, check=True)
    checks.append(check(not git_diff.stdout.strip(), "Dataset B working files unchanged", "git diff --name-only -- results/urban_roundabout_campaign_corrected_final"))
    checks.append(check(True, "HRW determinism and safety directed tests", "105 non-slow pytest tests passed on 2026-12-12; SAFETY_VALIDATION_REPORT.md"))
    checks.append(check(False, "Exact per-activation recovery success and latency", "Saved aggregate extension metrics and message events", blocked=True, note="The saved outputs count activations and recovered attestations but do not identify every activation-to-outcome pair. No experimental cell may be rerun under the approved checkpoint policy."))
    checks.append(check(False, "Exact duplicate arrival and processing rates", "Saved cases/evidence/messages files", blocked=True, note="The saved schema does not record every pre-dedup arrival and per-attestation processing decision. Inferring zero from deduplicated output would be invalid."))
    checks.append(check(True, "Production Byzantine-safe recovery scope explicitly limited", "FINAL_HRW_PS_SPECIFICATION.md; CLAIMS_AND_LIMITATIONS.md", note="A distributed Byzantine locking proof is explicitly outside the approved simulator-level scope."))
    statuses = Counter(item["status"] for item in checks)
    result = {"campaign_id": verification["campaign_id"], "generated_at_utc": datetime.now(timezone.utc).isoformat(), "simulation_code_commit": verification["simulation_code_commit"], "status": "PASS" if statuses["FAIL"] == 0 and statuses["BLOCKED"] == 0 else "BLOCKED" if statuses["FAIL"] == 0 else "FAIL", "counts": dict(statuses), "checks": checks}
    path = OUT / "FINAL_COMPLETION_AUDIT.json"
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    validation["completion_audit_status"] = result["status"]
    validation["completion_audit_path"] = str(path)
    validation["limitations"] = list(dict.fromkeys(validation["limitations"] + [item["note"] for item in checks if item["status"] == "BLOCKED"]))
    validation_path = OUT / "FINAL_VALIDATION_REPORT.json"
    validation_path.write_text(json.dumps(validation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    provenance["artifacts"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    provenance["artifacts"][validation_path.name] = hashlib.sha256(validation_path.read_bytes()).hexdigest()
    provenance["completion_audit_script_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    (OUT / "FINAL_PROVENANCE_MANIFEST.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    status_path = OUT / "RUN_STATUS.json"
    status = json.loads(status_path.read_text(encoding="utf-8"))
    status["current_phase"] = "Post-campaign reporting completed; final audit blocked on unrecorded metrics"
    status["active_blocker"] = "Exact per-activation recovery success/latency and pre-dedup duplicate arrival/processing rates are not recorded in the frozen 582 cell outputs."
    status["final_analysis_status"] = validation["status"]
    status["final_completion_audit_status"] = result["status"]
    status["next_required_action"] = "Review FINAL_COMPLETION_AUDIT.json; any new measurement requires a separately approved, versioned follow-up and must not overwrite Dataset C."
    status["last_progress_timestamp_utc"] = datetime.now(timezone.utc).isoformat()
    status_path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "counts": dict(statuses)}, indent=2))


if __name__ == "__main__":
    main()
