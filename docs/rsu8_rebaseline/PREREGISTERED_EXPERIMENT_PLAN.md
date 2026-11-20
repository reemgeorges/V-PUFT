# Scenario 5 — Prospective 8-RSU Dual-Architecture Rebaseline

**Status:** Preregistration; no new outcomes generated or inspected.  
**Branch/base:** research/rsu8-dual-architecture-2026-11-20 at a452ca103028f7a8d5feb397c1bc21c0c8d7e554.  
**Historical Method B source:** Dataset B is authoritative for its frozen historical analysis only; this is a new prospective population.

## Questions and scope

Compare C100 and Distributed under matched Scenario 5 inputs; estimate adding RSU-7/8 within each architecture; evaluate freshness, source-diversity and packet-delivery sensitivity at C8; measure two bounded diagnostic ablations. This study is separate from Dataset A/B, Phase 6 and prior 8-RSU/sensitivity/ablation results. No historical observations are pooled.

## Frozen architecture and configuration

- C6 is the frozen Phase 6 candidate six-sensor layout; C8 adds the already preregistered RSU-7/8 positions.
- RSU-7/8 are sensing-only. Voters remain RSU-1..4, f=1, q=3/4. This is V4, not V5.
- Main architectures: Centralized C100 (100 ms backhaul) and Distributed. C0 is not a new target.
- Keep simulation.rsu_count=6 in both sensor layouts so architecture/ledger-node construction stays fixed; sensor input contains six or eight RSUs. Test that RSU-7/8 cannot become ledger nodes/voters.
- Hold witness routing to RSU-1..6 with an experiment-only adapter. No production source/default changes.
- Use Dataset B effective configuration as reference. Change only preregistered sensor layout, architecture/backhaul, seed, one named sensitivity factor or ablation adapter.
- C100's 1.000 ms ledger delay is a fixed model offset; C100 does not model PBFT replication/quorum cost. The delays are not equivalent services.

## Paired cells

### Primary

Densities 20, 40, 60, 80, 100; ten fresh seeds 710001–710010. Generate one shared mobility/attack/emitted-message schedule per density-seed, then genuine C6 and C8 detections from that shared input. Replay each layout on both architectures.

Maximum: 5×10×2 layouts×2 architectures = **200 architecture cells** and **100 layout-trace cells**.

Pilot: densities 20/100, seeds 710001/710002; 8 layout traces and 16 architecture cells. Pilot is included in the total. Continue only if structural pairing checks pass; never select cells by outcomes. Before generation, scan archived manifests and local trace indexes for exact seed-field collision; any collision requires an amended committed plan before outcomes.

### Sensitivity — C8 only

Reuse eight primary traces: densities 20/100 and seeds 710001–710004. Baseline freshness=15 s, position-offset required sources=2, PDR=0.98. One factor at a time:
- freshness 12 and 30 s;
- required sources 1 and 3; source=1 is a weakened-policy stress case, not a recommendation;
- PDR 0.95 and 1.00; bounded stress/ideal-bound settings, not externally calibrated probabilities.

All other rules remain fixed. Seven configurations including baseline × 8 traces × 2 architectures =112 comparisons. Reuse 16 baseline outputs; at most **96 additional architecture runs**.

### Ablation — C8 only

Reuse the same eight traces and architectures. Compare baseline with:
- A_report_mass: use each fresh valid signed report in evidence mass while preserving actual root IDs and diversity gates. Weakens correlation suppression and is not deployable.
- C_no_diversity_gates: bypass root/source/zone/modality counts only; retain signatures, validity, freshness, weights, opposition, margin and crypto rule. Explicitly insecure counterfactual.

Three variants × 8 traces × 2 architectures =48 comparisons; reuse 16 baselines; at most **32 additional architecture runs**.

Maximum total: 100 SUMO layout-trace cells plus 328 architecture runs (200 primary, up to 96 sensitivity, up to 32 ablation). No expansion.

## Metric contract

Method B confusion counts: TP/FP/TN/FN; exclude only already_revoked_terminal_state rows and count them separately. Report Precision, state-aware Recall, FRR, F1 and MCC as pooled counts-derived metrics and macro seed means separately.

Fixed opportunity universe: each unique emitted malicious message ID in the shared attack schedule is one opportunity. Detected means an actual event names the message and its mapped 15-second case commits REVOKED. Protected means first committed vehicle revocation is strictly earlier than emission. Repeated copies do not multiply denominator. Keep detection and protection separate.

Also report eligible/terminal-excluded windows, case transitions and unobserved/no-event opportunities; roots/sources/cells; P95 E2E, transmission attempts, messages/case, PDR, P95 ledger delay, raw process CPU and peak memory. CPU is diagnostic and does not isolate QE compute.

## Decision Availability

Unit: malicious ground-truth case windows not already terminally REVOKED at case start. Capture the actual earliest pre-finalization QE result through behavior-preserving instrumentation, and test against unwrapped results.

Classify each nonterminal case exactly once:
1. insufficient_evidence: earliest QE rejects;
2. successful_committed_revocation: QE accepts and REVOKED commits;
3. central_server_unavailability: QE accepts, configured central availability prevents completion;
4. consensus_or_requalification_failure: QE accepts but distributed requalification/PBFT does not commit;
5. other_modeled_completion_failure: QE accepts and another recorded failure prevents completion; retain reason.

Terminal windows are separate. Decision Availability = successful revocations / cases whose actual earliest QE result qualified. Report insufficient evidence and the full nonterminal denominator separately. Do not infer QE result from final status. If execution short-circuits before QE, qualification is unknown. Central Bernoulli availability and distributed network/quorum are different fault models.

## Prospective decision framework

The previous 8-RSU pilot remains NO-GO under its preregistered resource limits. This campaign does not erase it.

Retain the prior C8-vs-C6 resource review limits: messages/case overhead ≤20%; P95 E2E overhead ≤5%. Preserve prior security checks: no new FP; FRR not above paired C6; precision drop ≤0.005; no lost observed opportunity in any pair; fixed protected-fraction gain ≥0.05 aggregate without density-mean regression; show root/source/cell diversity on common active cases. CPU is recorded but is not an acceptance gate here. Recall alone never promotes C8.

## Statistics, budget and stops

Seed within density is the experimental unit; cases/messages are not independent. Report paired differences; separate pooled counts from macro seed means. Primary intervals use descriptive paired bootstrap over ten seeds per density. Sensitivity/ablation use four seeds per density; report paired values and descriptive uncertainty, no broad significance claim.

At preregistration free C: 71,038,595,072 bytes. Previous C3 pilot maximum at density 100: CPU 12.734375 s, wall 12.995873 s, peak memory 52,569 KB; not a runtime guarantee.
- 6-hour total wall-time cap.
- 10 GB output cap; preserve ≥20 GB free.
- One simulation process at a time; checkpoint every cell.
- Stop if projected resource cap fails.
- Any identity/config/ground-truth mismatch stops the stage; no after-the-fact repair.
- Pilot structural failure stops campaign; no expansion.

## Freeze

New work only under docs/rsu8_rebaseline/ and results/rsu8_rebaseline/. Raw traces remain local under raw_traces/ and are Git-ignored. Commit this contract before execution. Later commits may contain validated scripts/manifests and compact summaries only. Do not change Dataset A/B, prior reports, main or historical results.
