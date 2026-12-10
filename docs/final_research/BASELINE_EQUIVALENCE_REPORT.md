# Clean RSU8 baseline equivalence — pending live pilot

**Gate status: BLOCKED by the measured RAM preflight.** No equivalence pass is
claimed, no `baseline-rsu8-original` reference has been created, and no Dataset
C cell has run. The pilot will not bypass the 2 GiB available-RAM threshold.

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

The live baseline result and comparison table are **not yet available**.
