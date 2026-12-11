# Clean RSU8 baseline equivalence — matched pilot gate passed

**Gate status: PASS for the four preregistered matched pilots.** A0 and A1 at
densities 20 and 100, seed 710001, match the V5 `primary_original_evidence`
reference on all recorded comparable fields. This is a pilot equivalence gate,
not a claim that every possible trace produces identical results. No Dataset C
cell has run.

## Reference provenance

- V5 worktree: `C:\Users\reemg\.codex\worktrees\9e5f\v10`.
- Profile: `primary_original_evidence`.
- Stage: `primary`, variant `baseline`, layout C8, density 20, seed 710001.
- Source outputs: `results/rsu8_v5_rebaseline/primary_original_evidence/primary/`
  in that read-only worktree.
- Its `RUN_CONTEXT.json` records archive-manifest SHA-256
  `700de8600f0d6ec1fd71513b802694c9cbea75a30fdc4ed04baa69f1c5430a81`,
  validators `rsu-1`…`rsu-5`, sensing-only `rsu-6`…`rsu-8`, quorum four,
  and effective distributed baseline hash
  `acf172de3e4e8ccf2f01581c79dc7dd4c202c70e1915d7e8e34d7541216da759`.
- The V5 C8 density-20 seed-710001 observation is TP 7, FP 0, TN 79, FN 2
  for both C100 and Distributed. The reference records C100 P95 E2E
  14,157.012590687404 ms and 42.88429752066116 messages/case. These are
  historical observations, not calibration targets.
- The prepared clean A1 configuration serializes to SHA-256
  `98e825b30461b224285763c7d6dc6a915a78fd38851b64d0d916450150aced82`,
  which differs from the V5 full-object hash above. Direct source inspection
  shows that V5 serializes additional abandoned evidence-availability fields
  and uses its own membership epoch. The frozen evidence, detector, policy, and
  network fields must be compared field by field; a full-object hash mismatch
  alone is not a scientific decision-rule mismatch. Runtime equivalence is
  still unproven.

## Prepared replay

`scripts/final_baseline_pilot.py` replays the SHA-verified archived C8 event
trace, loads the frozen Dataset B effective configuration, isolates each pilot
in a child process, and stores cases, evidence, first qualification attempts,
decisions, consensus, messages, metrics, context, and SHA-256 output hashes.
The A0 reference uses V5's exact seeded union-case C6/C8 draw ordering, with
verified C6 input used only for this equivalence step. Dataset C inputs remain
C8-only. A1 uses the original `first_observer_then_hash` strategy. Neither
pilot changes scientific thresholds or attack generation.

## Required comparison after the resource gate passes

Run A0 and A1 for density 20, seed 710001 using the safe command in
`results/final_rsu8_hrw_campaign/RUN_STATUS.json`, changing only the
architecture and output basename for A0. Then compare the historical
`METRICS_BY_SEED.csv`, `CASE_DECISIONS.csv`, `CASE_EVIDENCE_DIVERSITY.csv`, and
`DECISION_AVAILABILITY.csv` against the new pilot's inputs and outputs.
Compare case IDs and truth, attestation IDs and roots, first QE result,
decision and trust state, consensus and ledger counts, Method B confusion
counts, message attempts and bytes, and simulated latency. Record any
discrepancy and its cause before declaring equivalence. A mismatch may arise
from a deliberate security correction; it must not be hidden by threshold
tuning.

## Measured pilot comparisons

Each result was produced by one isolated child process from C8 density/seed
input, then checked against the read-only V5 `primary_original_evidence`
reference. The comparison verifies the pilot output SHA-256 manifest, raw trace
hash, 40 comparable metrics, all case IDs and ground truth, ten decision fields
per case, first QE result per case, and delivered evidence row content keyed by
case, root, source, and observation time. The comparison does not yet compare
AttestationID directly. Host runtime is excluded because it is diagnostic.

| Pilot | V5 comparison | Metrics | Decision fields | First QE cases | Delivered evidence rows | TP/FP/TN/FN |
|---|---|---:|---:|---:|---:|---|
| A0, d20, 710001 | PASS | 40 | 1,210 | 121 | 5,092 | 7/0/79/2 |
| A1, d20, 710001 | PASS | 40 | 1,210 | 121 | 5,092 | 7/0/79/2 |
| A1, d100, 710001 | PASS | 40 | 5,740 | 574 | 20,779 | 30/0/393/14 |
| A0, d100, 710001 | PASS | 40 | 5,740 | 574 | 20,779 | 30/0/393/14 |

The four `REFERENCE_COMPARISON.json` records and each complete pilot directory
are preserved under `results/final_rsu8_hrw_campaign/pilots/`. These are
diagnostic Phase 3 outputs, **not** cells in the 582-cell Dataset C manifest.
The completed pilots will not be rerun. The baseline reference is to be tagged
at the validated clean implementation commit before HRW-PS integration.

## Scope and limits of the gate

The 40 matched metrics include TP/TN/FP/FN, Method B precision/recall/FRR/F1/MCC,
messages, bytes, PDR, simulated latency, consensus success and liveness counts,
ledger blocks, and ledger consistency delay. Case IDs, ground truth, ten trust
decision fields per case, first QE outcomes and reasons, and delivered evidence
rows also match. The pilot stores complete consensus and transport records;
the historical compact reference does not expose every individual consensus
message for byte-for-byte comparison. AttestationID is retained in the pilot
input cases; the historical delivered-evidence CSV row comparison uses case,
root, source, observation time, and evidence fields rather than AttestationID.
Those distinctions remain explicit for the final validation audit.
