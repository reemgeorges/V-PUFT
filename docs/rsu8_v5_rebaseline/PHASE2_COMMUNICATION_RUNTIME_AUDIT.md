# Phase 2: bounded V4/V5 communication and runtime audit

## Scope and reproducibility

This audit replays the frozen C8, density-20, seed-710001 trace. It changes validator membership and the opt-in Evidence Availability protocol only. All eight RSUs sense. V4 has validators RSU-1 through RSU-4 and quorum 3/4; V5 has RSU-1 through RSU-5 and quorum 4/5, f=1. The V5 configuration without availability is a **diagnostic control with weaker evidence availability guarantees**, not a substitute for the signed primary configuration. QE, detector, evidence weights, attack schedule, and ground truth are unchanged.

The paired audit selects cases in `(opened_at, case_id)` order. One case was already terminal and is excluded from TP/FP/TN/FN; all selected cases remain in the communication denominator. The 20-case subset contains 409 original evidence items and 72 fixed attack-message opportunities. `messages/case` is **all attempted transmissions, including retransmissions, divided by 20 selected cases**. Bytes sum each attempted message's simulated `size_bytes`. `messages/item` divides by 409 original attestations. No cross-study denominator is silently substituted. The 8-case diagnostic uses the same counting method with 133 items and 28 opportunities. Trace and configuration hashes and selected IDs are recorded in each `RUN_CONTEXT.json` and variant JSON. Existing historical outputs are untouched.

Run the bounded paired replay with:

```powershell
& 'C:\Users\reemg\OneDrive\Desktop\master\6\v10\.venv\Scripts\python.exe' -m scripts.audit_rsu8_v5_communication --trace-manifest 'C:\Users\reemg\OneDrive\Desktop\master\6\v10-rsu8-dual-architecture-2026-11-20\results\rsu8_rebaseline\TRACE_MANIFEST.json' --cases 20 --timeout-seconds 300 --output results/rsu8_v5_rebaseline/phase2_communication_audit_20_cases
```

Use a **new output directory** for a rerun; the script refuses to overwrite an existing one. Each variant is a child process with a parent-enforced five-minute cap and per-variant checkpoint. Results and case IDs are checked before comparison.

## Paired measurements

| Metric, 20 selected cases | V4 reference | V5 without availability | V5 signed availability |
| --- | ---: | ---: | ---: |
| Attempted transmissions | 536 | 577 | 10,468 |
| Transmitted bytes | 515,264 | 591,264 | 4,260,192 |
| Retransmissions | 7 | 9 | 203 |
| Messages/case | 26.80 | 28.85 | 523.40 |
| Messages/original evidence item | 1.311 | 1.411 | 25.594 |
| TP/FP/TN/FN | 4/0/15/0 | 4/0/15/0 | 4/0/15/0 |
| Recall | 1.00 | 1.00 | 1.00 |
| Fixed opportunity detection | 48/72 | 48/72 | 48/72 |
| Decision Availability | 4/4 | 4/4 | 4/4 |
| Simulated P95 E2E, ms | 14,070.44 | 14,083.48 | 14,142.95 |
| P95 ledger delay, ms | 12.56 | 18.00 | 18.00 |
| PDR | 0.98694 | 0.98440 | 0.98061 |
| Ledger blocks / consistent | 4 / yes | 4 / yes | 4 / yes |
| Child host elapsed, seconds | 0.454 | 0.656 | 35.45 |

The fifth validator, including its changed coordinator pool, accounts for **41 additional attempts** (2.05/case) in the no-availability control. Enabling signed availability on V5 accounts for **9,891 additional attempts** (494.55/case), plus 3,668,928 transmitted bytes, on the same input. These differences are causal contrasts for this subset, not population estimates. The initial 121-case smoke's 1,043.22 messages/case is therefore plausible under a different evidence density and case mix; this 20-case subset must not be used as its replacement.

The 8-case paired diagnostic shows the same direction: V4 156 attempts (19.50/case), V5 without availability 161 (20.125/case), and V5 signed availability 3,391 (423.875/case). All three give TP/FP/TN/FN 1/0/6/0, 10/28 fixed opportunities, and Decision Availability 1/1. Decision identities, committed status, and new states match across these three 8-case variants; consensus records show V4 prepare/commit vote count 4 and V5 count 5 for the committed case, satisfying their respective quorums. This is a bounded identity check, not a proof of equivalence for all traces.

## Exact transmission source on the 20-case subset

| Type | Attempts | Bytes | Retries |
| --- | ---: | ---: | ---: |
| Evidence announcements | 1,914 | 1,347,456 | 37 |
| Signed receipt dissemination | 8,342 | 2,135,552 | 162 |
| Evidence bundle forwarding | 17 | 692,992 | 1 |
| PBFT PRE-PREPARE | 17 | 9,248 | 1 |
| PBFT PREPARE | 81 | 28,512 | 1 |
| PBFT COMMIT | 81 | 28,512 | 1 |
| Ledger replication | 16 | 17,920 | 0 |

Announcements and receipts are **10,256/10,468 = 97.97%** of attempts and 3,483,008/4,260,192 = 81.76% of bytes. PBFT is 179 attempts, or 1.71%; ledger replication is 16. The availability certificates are embedded in protocol payloads and incur no separate transmission type here. No evidence retrieval/reconciliation exchange or read-cache synchronization occurred in this subset, so their measured transmission count is zero. No extra duplicate-announcement or repeated-reconciliation loop is needed to explain the overhead.

The fanout exactly reconstructs the counts. Of 409 evidence items, 168 originate at validators and 241 at sensing-only RSUs. First announcements are `168×4 + 241×5 = 1,877`, plus 37 retries = 1,914. Five validators each disseminate its signed receipt to four peers for each item: `409×5×4 = 8,180`, plus 162 retries = 8,342. The protocol is therefore amplified by **per-item, all-validator receipt broadcast**. Duplicate receipt transmission is by design rather than a detected accidental resend. Verification caching may reduce local cryptographic work, but it does not reduce this network fanout.

## Prior optimization evidence and decision

The earlier frozen density-20, seed-2101 C3 replay is in `results/evidence_availability_optimization/replay_20_2101_final2/` and `docs/post_seminar/EVIDENCE_AVAILABILITY_OPTIMIZATION_NO_GO_AR.md`. Its denominator is 121 input cases on a **different trace**, so its numbers are not pooled with C8. The full signed reference used 1,045.23 messages/case, TP 5, and fixed opportunity detection 4/19. Validator-local exact-attestation verification cache used the **same 1,045.23 messages/case** and TP 5, with a single-run CPU observation 218.28→81.16 seconds; the report records substantial CPU variance and does not establish a stable speedup. It is an already implemented opt-in feature, but not a communication fix. Coordinator-only receipt dissemination used 356.54 messages/case and TP 5, but reduces receipt visibility and was a security no-go. Full-payload case batching used 89.33 messages/case but TP fell 5→4, fixed opportunity detection 4/19→3/19, and simulated P95 E2E rose by about 1.03 seconds. The combined 31.50 messages/case option inherited that loss. None is enabled for the primary V5 architecture. No new protocol optimization is justified as scientifically acceptable by these measurements.

## Runtime measurement and guardrails

The Phase 1 full-cell `wall_seconds=10,978.719` conflicts with observed command duration; its exact cause cannot be established from persisted records. Do not use it for throughput or campaign projections. The audit independently records `perf_counter_ns`, `monotonic_ns`, UTC epoch elapsed, and parent process elapsed. The clocks agreed within the recorded tolerance on bounded runs; for the 20-case signed V5 replay the child elapsed about 35.45 seconds. These host timings are distinct from simulated P95 E2E. Future V5 cell records take `wall_seconds` from the supervising parent's monotonic clock, retain the worker value as `worker_wall_seconds_diagnostic`, and cross-check a second performance clock. This change does not rewrite the Phase 1 output. The full rebaseline runner now enforces a 15-minute **per-cell child-process timeout** in addition to its six-hour active-stage, output-size, and disk-space checks between cells. A timed-out cell is not appended to the checkpoint. Resume safety and trace verification remain in place. The cap bounds a cell; it does not establish that the full campaign can finish under six hours.

## Integrity findings and decision gate

The frozen V4 manifest has two stale SHA-256 entries for `density_metrics_by_seed.csv` and `density_decisions.csv`; the corresponding data files on current main and the C8 research branch have identical actual hashes. The manifest is not rewritten. The pre-existing uncommitted Chapter 5 `ablation_c_tradeoff` semantic check expects seven opportunity counts absent from the current prose; those user files are not changed here. The 8-case decision comparison found no identity/classification change; the 20-case aggregate results match, but exhaustive decision-identity equivalence and asynchronous failure behavior remain unproven.

The signed five-validator configuration maintains the modeled 4/5 quorum and availability checks, but the communication overhead is a **research blocker for declaring full-campaign resource feasibility**. The simulator still lacks VIEW-CHANGE/NEW-VIEW and cannot guarantee completeness of evidence that was never announced; a complete Byzantine fault-tolerance proof is not claimed. A communication redesign must retain signed receipts and be evaluated on classification, opportunity detection, timing, PDR, and integrity. CPU remains diagnostic, never an acceptance gate.

Verification on this integration: `pytest -q -o addopts='' tests` with the required external `VPUFT_POST_SEMINAR_TRACE` fixture: **233 passed**. The separate Chapter 5 document test: **2 passed, 1 pre-existing failure** (`ablation_c_tradeoff`). The bounded audit output was checked for matching selected case IDs and completed checkpoints; the 8-case decision comparison contains no differences. Neither test run changes the frozen data.

Before a 200-cell primary, 96-cell sensitivity, or 32-cell ablation run: (1) specify and test any security-preserving receipt aggregation/deduplication protocol with explicit certificate verification; (2) repeat bounded paired C8 cells across at least one other density/seed with monotonic host timing and fixed denominators; (3) run one representative full 121-case V5 cell under the 15-minute cap to measure actual disk, host elapsed, messages, bytes, P95 E2E, PDR, and decisions; (4) calculate campaign time/space from measured cell distributions and explicit margin; (5) require no decision/opportunity regression and valid 4/5 certificates before opening the full campaign gate. The full campaigns were **not** launched in Phase 2.
