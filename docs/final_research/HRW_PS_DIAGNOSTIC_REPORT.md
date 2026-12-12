# HRW-PS recovery correctness diagnostic — scientific review copy

**Status:** 16/16 diagnostic cells completed and independently output-hash verified; zero pending or failed. The frozen Dataset C campaign remains 582/582 verified and unchanged. This is a one-seed mechanism diagnostic, not a replacement for Dataset C or a new population-level estimate. The repair implementation is commit `aa3a7e5832bc43856409daeed6cf1b3759265aa6`, descended from the preserved `3066e2d5822f94595aa7a7617a3e8bd2e0b645e1`. [Diagnostic protocol](HRW_PS_DIAGNOSTIC_PLAN.md), [manifest](../../results/hrw_ps_recovery_diagnostic_v2/RUN_MANIFEST.csv), [verified status](../../results/hrw_ps_recovery_diagnostic_v2/RUN_STATUS.json), [diagnostic provenance](../../results/hrw_ps_recovery_diagnostic_v2/DIAGNOSTIC_PROVENANCE.json), [frozen cell verification](../../results/final_rsu8_hrw_campaign/FINAL_CELL_VERIFICATION.json).

## What changed and what was checked

The repair binds each asynchronous recovery request's completion callback to the response callback for that **same source buffer**. The case and subject remain enclosed by that case's `activate_recovery` invocation. The original attestation objects, IDs, signatures, observation roots, source identities and timestamps are inserted without rewriting. The original deduplication and QE path then runs unchanged. [Corrected implementation](../../src/vpuft/architectures/distributed_extension.py), [regression test](../../tests/test_hrw_recovery_diagnostic.py).

The regression creates three signed source groups with **2+15+15=32** attestations and asserts that all 32 distinct IDs reach case processing, while preserving signatures, roots and observed times. It does **not** assert all evidence qualifies. Instrumentation-on/off directed tests cover normal and all three fault profiles and require identical decisions, transport attempts, consensus, ledger blocks, evidence rows and extension counters. The non-slow repository suite passed after the repair. Scientific settings, network semantics and normal ACK/status behavior were not changed. The new event log is only written for A2 diagnostic cells.

For all eight A1 diagnostic cells and both A2 normal cells, saved `decisions.json`, `messages.json`, `consensus.json`, `evidence.json`, and `qualifications.json` are exactly equal to their frozen references. Every reported metric except host/runtime diagnostics is also exactly equal. This is a stronger normal-path and A1 control check than equality of aggregate confusion counts alone.

The approved matrix is A1/A2 × density 20/100 × seed 710001 × normal/crash/ACK-then-stall/transient delay. For all 16 cells, the diagnostic runner checked matching C8 trace and effective scientific configuration hashes against the corresponding frozen reference before execution. It used one child process per cell, a 2 GiB available-RAM gate, a 20 GB free-disk reserve, an exclusive diagnostic lock, atomic output directories and SHA-256 checkpoints. [Runner](../../scripts/run_hrw_recovery_diagnostic.py), [analysis script](../../scripts/analyze_hrw_recovery_diagnostic.py), [full-precision comparison CSV](../../results/hrw_ps_recovery_diagnostic_v2/DIAGNOSTIC_METRICS.csv).

## Findings

- **Measured repair effect at density 100, seed 710001:** A2 under each of the three coordinator faults rises from **25 TP / 22 FN, Recall 0.5319** in the frozen implementation to **30 TP / 14 FN, Recall 0.6818** after repair. Five specific frozen missed revocations become committed in each profile, with no case reversing from committed to uncommitted. The changed FN count also reflects the terminal-state/Method B denominator. A1 and A2 normal cells retain their original decisions and metrics, and all eight A1 diagnostic cells match their frozen metrics.
- **Measured remaining failure at density 20:** A2 under each fault remains **6 TP / 3 FN, Recall 0.6667**, versus A2 normal **7 TP / 2 FN, Recall 0.7778**. In the remaining missed case `case-urban_roundabout-710001-veh_013-w0002`, the corrected stall output records **145/145 arrived attestations**, five expired, 126 correlated suppressions and `insufficient_independent_evidence_diversity`. Complete arrival rules out the callback loss for that case. The saved result does not isolate whether the five expirations are decisive versus the diversity composition; no threshold or freshness adjustment was made.
- **Saved witness repaired:** `case-urban_roundabout-710001-veh_020-w0001` at density 100, ACK-then-stall, had **2/32 arrived**, zero expired, no qualification and no revocation in frozen Dataset C, despite three delivered responses. The corrected diagnostic has **32/32 arrived**, two expired at the later qualification time, and a **committed revocation**. This demonstrates that correction of source binding can restore a decision without forcing all evidence to qualify. The two expired attestations remain subject to the original freshness rule.
- **Recovery measurement:** Every logged activation in these A2 cells has a linked outcome. Collection completed for all **29/29 density-20** and **137/137 density-100** activations per fault profile. This is *collection completion*, not malicious-case detection: only **1/4 activated malicious cases** at density 20 and **9/20** at density 100 were QE-qualified and committed. Other activated cases include legitimate no-QE outcomes. The full event-derived table below gives collection and outcome latency, trigger and evidence accounting.
- **Measured trigger/failure paths:** All 29 density-20 and 137 density-100 crash activations were logged as `delivery_ack_timeout`; stall and transient activations were logged as `progress_absent`. After recovery, the saved QE failure reasons are **23 diversity failures** per density-20 fault cell and **86 diversity plus one weighted-margin failure** per density-100 fault cell. Other activations can end at terminal-state handling without a new QE evaluation; no missing QE row is labeled a qualification failure. Per-activation triggers and reasons are preserved in the separate activation CSV.
- **Traffic and performance:** Normal-path A2 attempted message counts are unchanged by this callback repair. Faulted A2 density-100 messages/case rise by about **0.46** because restored qualifications launch the original validation, PBFT and ledger path. P95 E2E rises by about **50 ms** under crash and **38 ms** under stall/transient. These increases accompany recovered revocations and are not an optimized communication result. A1 metrics are unchanged. The detailed table includes precision, Recall, FRR, F1, MCC, conditional Decision Availability, PDR, P95, attempted messages, and consensus/ledger overhead.

## Interpretation and limits

The response-binding defect is confirmed by code, the directed regression and the frozen/corrected witness. Its correction restores the expected evidence set in that witness and restores five density-100 revocations per fault profile for the tested seed. It **does not** prove that HRW-PS achieves equal fault Recall to A1 across the four-seed fault campaign: only one seed was rerun, and A1/A2 still expose different case sets to a fixed `rsu-1` fault. The density-20 remaining pre-QE failure demonstrates that correct delivery alone is insufficient for every malicious case. No comparative significance or full-Dataset-C corrected claim is made.

Recovery success is reported in layers: collection complete, **all source-specific requested IDs returned without a request/response failure**, QE evaluated, QE qualified, and committed revocation. Collection completion and strict return success are separately recorded, although both are 29/29 or 137/137 in these cells. A benign or insufficient-QE case can complete recovery without revocation. Collection latency runs from activation to completion of all source-response callbacks; outcome latency runs from activation to qualification or finalization. Duplicate arrival counts repeated `(CaseID, AttestationID)` among logged collector arrivals, including across collectors. Duplicate recovery processing counts rejected duplicate IDs at the recovered-set insertion point. A zero is supported by event-level denominators in these **new** cells only; it must not be retroactively assigned to frozen Dataset C. Requested and returned IDs count transport response payload identities; accepted IDs also include standby-local buffer entries, so accepted can exceed returned. [Metric definitions](HRW_PS_DIAGNOSTIC_PLAN.md), [event logs](../../results/hrw_ps_recovery_diagnostic_v2/cells/).

No duplicate ID was observed at collector arrival, recovery-set insertion, or final case processing in these diagnostic cells. The [full comparison CSV](../../results/hrw_ps_recovery_diagnostic_v2/DIAGNOSTIC_METRICS.csv) gives each zero with its separate `evidence_arrivals`, `recovery_processing_attempts`, or `case_processing_attempts` denominator. This observation does not test a forced duplicate-injection profile and does not establish a general zero duplicate rate.

All **498 individual activation outcomes and exact simulated latencies** are preserved in [RECOVERY_ACTIVATIONS.csv](../../results/hrw_ps_recovery_diagnostic_v2/RECOVERY_ACTIVATIONS.csv), linked by activation ID to their case and fault profile. The [provenance file](../../results/hrw_ps_recovery_diagnostic_v2/DIAGNOSTIC_PROVENANCE.json) hashes this CSV, the 16-row comparison, the analysis script and the diagnostic manifest.

## Communication overhead investigation; proposal only

The frozen normal-path mean A1→A2 increase remains **30.02→45.48 attempted messages/case**. The [root-cause analysis](HRW_PS_ROOT_CAUSE_ANALYSIS.md) attributes about **7.01** to HRW's nonlocal evidence forwarding and **8.45** to ACK/query/response traffic; PBFT and ledger are nearly unchanged. The callback repair deliberately preserves that traffic. The current simulator's transport completion callback supplies modeled delivery feedback, while an application-level ACK can still represent an explicit receipt in a distributed deployment. The saved normal cells include **34,746 status-query attempts after first QE evaluation** and **1,949 after committed finalization**, so the unconditional scheduled check is redundant at least for already-progressed cases.

**Minimal candidate for separate review, not implemented:** retain existing bounded delivery feedback/ACK and source recovery on failed delivery. At each scheduled progress check, first require the case to be unresolved and to have no modeled legitimate progress; cancel or skip checks after qualification (including legitimate no-QE) or finalization. Keep the existing timeout, retry, and recovery path for truly absent progress. This would suppress unnecessary queries/responses without changing HRW assignment, evidence forwarding, security rules or PBFT. Before adoption, a separately approved test must show that suppression does not hide ACK-then-stall or late-primary failure, and it must account for source-visible progress rather than relying on private global simulator knowledge. No communication optimization or additional cell was executed here.

## Complete numerical comparison

Values below are display-rounded from [DIAGNOSTIC_METRICS.csv](../../results/hrw_ps_recovery_diagnostic_v2/DIAGNOSTIC_METRICS.csv). `Old` is the frozen reference and `New` is the versioned correction. Conditional Decision Availability has the frozen definition: committed malicious revocations divided by initially QE-qualified malicious nonterminal cases; pre-QE failures are reported separately. A0 is outside the approved fault diagnostic matrix. `NA` indicates an undefined or nonapplicable denominator.

### Security and availability: all 16 pairs

| Arch | Density | Fault | Version | TP/TN/FP/FN | Precision | Recall B | FRR | F1 | MCC | Availability | Pre-QE malicious |
|---|---|---|---|---|---|---|---|---|---|---|---|
| A1 | 20 | normal | OLD | 7/79/0/2 | 1.0000 | 0.7778 | 0.00000 | 0.8750 | 0.8710 | 1.000 | 2 |
| A1 | 20 | normal | NEW | 7/79/0/2 | 1.0000 | 0.7778 | 0.00000 | 0.8750 | 0.8710 | 1.000 | 2 |
| A1 | 20 | coordinator_crash | OLD | 7/88/0/2 | 1.0000 | 0.7778 | 0.00000 | 0.8750 | 0.8721 | 1.000 | 2 |
| A1 | 20 | coordinator_crash | NEW | 7/88/0/2 | 1.0000 | 0.7778 | 0.00000 | 0.8750 | 0.8721 | 1.000 | 2 |
| A1 | 20 | ack_then_stall | OLD | 7/88/0/2 | 1.0000 | 0.7778 | 0.00000 | 0.8750 | 0.8721 | 1.000 | 2 |
| A1 | 20 | ack_then_stall | NEW | 7/88/0/2 | 1.0000 | 0.7778 | 0.00000 | 0.8750 | 0.8721 | 1.000 | 2 |
| A1 | 20 | transient_delay | OLD | 7/79/0/2 | 1.0000 | 0.7778 | 0.00000 | 0.8750 | 0.8710 | 1.000 | 2 |
| A1 | 20 | transient_delay | NEW | 7/79/0/2 | 1.0000 | 0.7778 | 0.00000 | 0.8750 | 0.8710 | 1.000 | 2 |
| A1 | 100 | normal | OLD | 30/393/0/14 | 1.0000 | 0.6818 | 0.00000 | 0.8108 | 0.8114 | 1.000 | 14 |
| A1 | 100 | normal | NEW | 30/393/0/14 | 1.0000 | 0.6818 | 0.00000 | 0.8108 | 0.8114 | 1.000 | 14 |
| A1 | 100 | coordinator_crash | OLD | 30/414/0/17 | 1.0000 | 0.6383 | 0.00000 | 0.7792 | 0.7830 | 1.000 | 17 |
| A1 | 100 | coordinator_crash | NEW | 30/414/0/17 | 1.0000 | 0.6383 | 0.00000 | 0.7792 | 0.7830 | 1.000 | 17 |
| A1 | 100 | ack_then_stall | OLD | 30/414/0/17 | 1.0000 | 0.6383 | 0.00000 | 0.7792 | 0.7830 | 1.000 | 17 |
| A1 | 100 | ack_then_stall | NEW | 30/414/0/17 | 1.0000 | 0.6383 | 0.00000 | 0.7792 | 0.7830 | 1.000 | 17 |
| A1 | 100 | transient_delay | OLD | 30/393/0/14 | 1.0000 | 0.6818 | 0.00000 | 0.8108 | 0.8114 | 1.000 | 14 |
| A1 | 100 | transient_delay | NEW | 30/393/0/14 | 1.0000 | 0.6818 | 0.00000 | 0.8108 | 0.8114 | 1.000 | 14 |
| A2 | 20 | normal | OLD | 7/79/0/2 | 1.0000 | 0.7778 | 0.00000 | 0.8750 | 0.8710 | 1.000 | 2 |
| A2 | 20 | normal | NEW | 7/79/0/2 | 1.0000 | 0.7778 | 0.00000 | 0.8750 | 0.8710 | 1.000 | 2 |
| A2 | 20 | coordinator_crash | OLD | 6/83/0/3 | 1.0000 | 0.6667 | 0.00000 | 0.8000 | 0.8021 | 1.000 | 3 |
| A2 | 20 | coordinator_crash | NEW | 6/83/0/3 | 1.0000 | 0.6667 | 0.00000 | 0.8000 | 0.8021 | 1.000 | 3 |
| A2 | 20 | ack_then_stall | OLD | 6/83/0/3 | 1.0000 | 0.6667 | 0.00000 | 0.8000 | 0.8021 | 1.000 | 3 |
| A2 | 20 | ack_then_stall | NEW | 6/83/0/3 | 1.0000 | 0.6667 | 0.00000 | 0.8000 | 0.8021 | 1.000 | 3 |
| A2 | 20 | transient_delay | OLD | 6/83/0/3 | 1.0000 | 0.6667 | 0.00000 | 0.8000 | 0.8021 | 1.000 | 3 |
| A2 | 20 | transient_delay | NEW | 6/83/0/3 | 1.0000 | 0.6667 | 0.00000 | 0.8000 | 0.8021 | 1.000 | 3 |
| A2 | 100 | normal | OLD | 30/393/0/14 | 1.0000 | 0.6818 | 0.00000 | 0.8108 | 0.8114 | 1.000 | 14 |
| A2 | 100 | normal | NEW | 30/393/0/14 | 1.0000 | 0.6818 | 0.00000 | 0.8108 | 0.8114 | 1.000 | 14 |
| A2 | 100 | coordinator_crash | OLD | 25/413/0/22 | 1.0000 | 0.5319 | 0.00000 | 0.6944 | 0.7106 | 1.000 | 22 |
| A2 | 100 | coordinator_crash | NEW | 30/393/0/14 | 1.0000 | 0.6818 | 0.00000 | 0.8108 | 0.8114 | 1.000 | 14 |
| A2 | 100 | ack_then_stall | OLD | 25/413/0/22 | 1.0000 | 0.5319 | 0.00000 | 0.6944 | 0.7106 | 1.000 | 22 |
| A2 | 100 | ack_then_stall | NEW | 30/393/0/14 | 1.0000 | 0.6818 | 0.00000 | 0.8108 | 0.8114 | 1.000 | 14 |
| A2 | 100 | transient_delay | OLD | 25/413/0/22 | 1.0000 | 0.5319 | 0.00000 | 0.6944 | 0.7106 | 1.000 | 22 |
| A2 | 100 | transient_delay | NEW | 30/393/0/14 | 1.0000 | 0.6818 | 0.00000 | 0.8108 | 0.8114 | 1.000 | 14 |

### Transport, latency, consensus and ledger: all 16 pairs

| Arch | Density | Fault | Version | Attempts/case | Bytes/case | P95 E2E ms | PDR | PBFT share | Ledger share | P95 ledger ms | Blocks | PBFT success | Safety violations |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A1 | 20 | normal | OLD | 32.950 | 30498.6 | 14116.23 | 0.9819 | 0.0785 | 0.0070 | 18.90 | 7 | 1.000 | 0 |
| A1 | 20 | normal | NEW | 32.950 | 30498.6 | 14116.23 | 0.9819 | 0.0785 | 0.0070 | 18.90 | 7 | 1.000 | 0 |
| A1 | 20 | coordinator_crash | OLD | 32.950 | 30498.6 | 14116.23 | 0.9819 | 0.0785 | 0.0070 | 18.90 | 7 | 1.000 | 0 |
| A1 | 20 | coordinator_crash | NEW | 32.950 | 30498.6 | 14116.23 | 0.9819 | 0.0785 | 0.0070 | 18.90 | 7 | 1.000 | 0 |
| A1 | 20 | ack_then_stall | OLD | 33.579 | 30558.9 | 14116.23 | 0.9815 | 0.0770 | 0.0069 | 18.90 | 7 | 1.000 | 0 |
| A1 | 20 | ack_then_stall | NEW | 33.579 | 30558.9 | 14116.23 | 0.9815 | 0.0770 | 0.0069 | 18.90 | 7 | 1.000 | 0 |
| A1 | 20 | transient_delay | OLD | 32.950 | 30498.6 | 14116.23 | 0.9819 | 0.0785 | 0.0070 | 18.90 | 7 | 1.000 | 0 |
| A1 | 20 | transient_delay | NEW | 32.950 | 30498.6 | 14116.23 | 0.9819 | 0.0785 | 0.0070 | 18.90 | 7 | 1.000 | 0 |
| A1 | 100 | normal | OLD | 26.969 | 25334.5 | 14194.15 | 0.9795 | 0.0873 | 0.0078 | 15.29 | 30 | 1.000 | 0 |
| A1 | 100 | normal | NEW | 26.969 | 25334.5 | 14194.15 | 0.9795 | 0.0873 | 0.0078 | 15.29 | 30 | 1.000 | 0 |
| A1 | 100 | coordinator_crash | OLD | 26.970 | 25776.6 | 14194.24 | 0.9794 | 0.0873 | 0.0078 | 15.29 | 30 | 1.000 | 0 |
| A1 | 100 | coordinator_crash | NEW | 26.970 | 25776.6 | 14194.24 | 0.9794 | 0.0873 | 0.0078 | 15.29 | 30 | 1.000 | 0 |
| A1 | 100 | ack_then_stall | OLD | 27.279 | 25806.2 | 14194.24 | 0.9793 | 0.0863 | 0.0077 | 15.29 | 30 | 1.000 | 0 |
| A1 | 100 | ack_then_stall | NEW | 27.279 | 25806.2 | 14194.24 | 0.9793 | 0.0863 | 0.0077 | 15.29 | 30 | 1.000 | 0 |
| A1 | 100 | transient_delay | OLD | 26.970 | 25336.4 | 14199.52 | 0.9794 | 0.0873 | 0.0078 | 15.70 | 30 | 1.000 | 0 |
| A1 | 100 | transient_delay | NEW | 26.970 | 25336.4 | 14199.52 | 0.9794 | 0.0873 | 0.0078 | 15.70 | 30 | 1.000 | 0 |
| A2 | 20 | normal | OLD | 47.975 | 35897.9 | 14106.21 | 0.9829 | 0.0543 | 0.0048 | 13.18 | 7 | 1.000 | 0 |
| A2 | 20 | normal | NEW | 47.975 | 35897.9 | 14106.21 | 0.9829 | 0.0543 | 0.0048 | 13.18 | 7 | 1.000 | 0 |
| A2 | 20 | coordinator_crash | OLD | 46.686 | 36297.8 | 14893.14 | 0.9828 | 0.0480 | 0.0042 | 11.62 | 6 | 1.000 | 0 |
| A2 | 20 | coordinator_crash | NEW | 46.686 | 36297.8 | 14893.14 | 0.9828 | 0.0480 | 0.0042 | 11.62 | 6 | 1.000 | 0 |
| A2 | 20 | ack_then_stall | OLD | 48.843 | 38187.6 | 14944.91 | 0.9827 | 0.0459 | 0.0041 | 11.62 | 6 | 1.000 | 0 |
| A2 | 20 | ack_then_stall | NEW | 48.843 | 38187.6 | 14944.91 | 0.9827 | 0.0459 | 0.0041 | 11.62 | 6 | 1.000 | 0 |
| A2 | 20 | transient_delay | OLD | 48.843 | 38187.6 | 14944.91 | 0.9827 | 0.0459 | 0.0041 | 11.62 | 6 | 1.000 | 0 |
| A2 | 20 | transient_delay | NEW | 48.843 | 38187.6 | 14944.91 | 0.9827 | 0.0459 | 0.0041 | 11.62 | 6 | 1.000 | 0 |
| A2 | 100 | normal | OLD | 42.575 | 31669.3 | 14225.22 | 0.9808 | 0.0552 | 0.0050 | 15.52 | 30 | 1.000 | 0 |
| A2 | 100 | normal | NEW | 42.575 | 31669.3 | 14225.22 | 0.9808 | 0.0552 | 0.0050 | 15.52 | 30 | 1.000 | 0 |
| A2 | 100 | coordinator_crash | OLD | 41.350 | 34393.8 | 15169.81 | 0.9809 | 0.0474 | 0.0043 | 15.08 | 25 | 1.000 | 0 |
| A2 | 100 | coordinator_crash | NEW | 41.814 | 35732.6 | 15220.10 | 0.9809 | 0.0562 | 0.0051 | 14.82 | 30 | 1.000 | 0 |
| A2 | 100 | ack_then_stall | OLD | 43.401 | 35581.6 | 15240.17 | 0.9809 | 0.0452 | 0.0041 | 15.08 | 25 | 1.000 | 0 |
| A2 | 100 | ack_then_stall | NEW | 43.864 | 36959.7 | 15278.55 | 0.9809 | 0.0536 | 0.0049 | 14.64 | 30 | 1.000 | 0 |
| A2 | 100 | transient_delay | OLD | 43.401 | 35581.6 | 15240.17 | 0.9809 | 0.0452 | 0.0041 | 15.08 | 25 | 1.000 | 0 |
| A2 | 100 | transient_delay | NEW | 43.864 | 36959.7 | 15278.55 | 0.9809 | 0.0536 | 0.0049 | 14.64 | 30 | 1.000 | 0 |

### Event-level A2 recovery and duplicate measurements

| Density | Fault | Activations | Collected | QE evaluated | QE qualified | Revocations | Collect mean ms | Outcome mean ms | Requested IDs | Returned IDs | Accepted IDs | Duplicate rejected | Expired at processing | Dup arrivals/total | Dup arrival rate | Dup recovery process rate |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 20 | normal | 0 | 0 | 0 | 0 | 0 | NA | NA | 0 | 0 | 0 | 0 | 0 | 0/5092 | 0.0000 | NA |
| 20 | coordinator_crash | 29 | 29 | 24 | 1 | 1 | 21.14 | 22.73 | 670 | 670 | 928 | 0 | 65 | 0/4801 | 0.0000 | 0.0000 |
| 20 | ack_then_stall | 29 | 29 | 24 | 1 | 1 | 24.31 | 25.91 | 961 | 961 | 1219 | 0 | 84 | 0/6311 | 0.0000 | 0.0000 |
| 20 | transient_delay | 29 | 29 | 24 | 1 | 1 | 24.31 | 25.91 | 961 | 961 | 1219 | 0 | 84 | 0/6311 | 0.0000 | 0.0000 |
| 100 | normal | 0 | 0 | 0 | 0 | 0 | NA | NA | 0 | 0 | 0 | 0 | 0 | 0/20779 | 0.0000 | NA |
| 100 | coordinator_crash | 137 | 137 | 96 | 9 | 9 | 25.48 | 30.73 | 3376 | 3376 | 3892 | 0 | 265 | 0/19956 | 0.0000 | 0.0000 |
| 100 | ack_then_stall | 137 | 137 | 96 | 9 | 9 | 27.28 | 32.37 | 4199 | 4199 | 4715 | 0 | 323 | 0/25494 | 0.0000 | 0.0000 |
| 100 | transient_delay | 137 | 137 | 96 | 9 | 9 | 27.28 | 32.37 | 4199 | 4199 | 4715 | 0 | 323 | 0/25494 | 0.0000 | 0.0000 |

The reported duplicate recovery processing denominator is recovery_processing_attempts in the [full CSV](../../results/hrw_ps_recovery_diagnostic_v2/DIAGNOSTIC_METRICS.csv); normal cells have no recovery processing and therefore NA. All observed recovery duplicate rejections and all observed duplicate arrivals are zero in these diagnostic cells. The event log also records per-activation trigger and qualification-failure reason; the full-precision aggregate fields recovery_triggers and qualification_failures_after_recovery are in the same CSV.
