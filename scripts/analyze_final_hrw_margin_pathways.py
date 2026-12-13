"""Classify final composite margin qualification paths from saved QE rows."""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_hrw_ps_closure_v1"
SOURCE = ROOT / "results" / "urban_roundabout_campaign_corrected_final" / "effective_config.json"
OUTPUT = OUT / "FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv"


def main():
    frozen = json.loads(SOURCE.read_text(encoding="utf-8"))["policies"]
    with (OUT / "RUN_MANIFEST_COMPOSITE.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    selected = [r for r in rows if r["stage"] == "margin" or (r["stage"] == "primary" and int(r["density"]) in (20, 100) and int(r["seed"]) in range(710001, 710005))]
    if len(selected) != 120:
        raise ValueError(f"Expected 120 margin/reference cells, got {len(selected)}")
    records = []
    for row in selected:
        cell = Path(row["output_dir"])
        evidence = json.loads((cell / "evidence.json").read_text(encoding="utf-8"))
        policy_by_case = defaultdict(set)
        for item in evidence:
            policy_by_case[item["case_id"]].add(item["attack_type"])
        qualification_history = json.loads((cell / "qualifications.json").read_text(encoding="utf-8"))
        # Distributed validator requalification can save the same QE result
        # several times. Count one initial result per canonical case.
        first_by_case = {}
        for item in sorted(qualification_history, key=lambda q: q["time"]):
            first_by_case.setdefault(item["case_id"], item)
        qualifications = list(first_by_case.values())
        counts = Counter()
        shift = float(row["sensitivity_level"]) if row["stage"] == "margin" else 0.0
        for q in qualifications:
            policies = policy_by_case.get(q["case_id"], set())
            if len(policies) != 1:
                raise ValueError(f"Ambiguous inferred policy for {q['case_id']}")
            policy = next(iter(policies))
            threshold = frozen[policy]["margin_threshold"] + (0.0 if policy == "benign" else shift)
            reason = q["reason"]
            if reason == "cryptographic_decisive_evidence":
                if not frozen[policy]["cryptographic_decisive"]:
                    raise ValueError(f"Crypto path in noncrypto policy {policy}")
                if not q["qualified"]:
                    raise ValueError("Cryptographic decisive result was unqualified")
                # Replay and Certificate Tamper require one root, source, zone,
                # and modality. A decisive supporting root above the margin
                # threshold also exceeds minimum representative weight (0.05),
                # so the diversity gate is necessarily satisfied. The saved
                # regularized margin therefore resolves Both vs Crypto Only.
                required = frozen[policy]
                if any(required[f"required_{name}"] != 1 for name in ("roots", "sources", "zones", "modalities")):
                    raise ValueError("Crypto diversity shortcut no longer valid")
                if threshold < required["min_representative_weight"]:
                    raise ValueError("Crypto representative threshold shortcut invalid")
                pathway = "Both" if q["decision_margin"] >= threshold else "Crypto Only"
            elif reason == "evidence_qualified":
                if not q["qualified"] or q["decision_margin"] < threshold:
                    raise ValueError("Weighted QE path inconsistent with margin")
                pathway = "Weighted Only"
            else:
                if q["qualified"]:
                    raise ValueError(f"Unrecognized positive QE reason {reason}")
                pathway = "Neither"
            counts[(policy, pathway)] += 1
        for policy in frozen:
            for pathway in ("Crypto Only", "Weighted Only", "Both", "Neither"):
                records.append({"cell_id": row["cell_id"], "stage": row["stage"], "architecture": row["architecture"], "density": row["density"], "seed": row["seed"], "margin_level": row["sensitivity_level"] if row["stage"] == "margin" else "baseline", "inferred_policy": policy, "qualification_pathway": pathway, "cases": counts[(policy, pathway)]})
    temp = OUTPUT.with_suffix(".csv.tmp")
    with temp.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)
    temp.replace(OUTPUT)
    print(f"PASS: {len(selected)} cells; {len(records)} policy-pathway rows")


if __name__ == "__main__":
    main()
