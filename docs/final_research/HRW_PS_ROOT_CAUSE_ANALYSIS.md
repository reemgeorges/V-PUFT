# HRW-PS root-cause analysis of frozen Dataset C

**Scope and provenance.** This is a read-only analysis of the 582/582 SHA-256-verified Dataset C cells and source at `3066e2d5822f94595aa7a7617a3e8bd2e0b645e1` (12 December 2026). No cell was rerun, no trace regenerated, and no simulator or frozen configuration changed. The cell outputs were produced by simulation-code commit `96e874db0b5f0d9e091d8e22e54541ed7cda8e20`, recorded in [FINAL_COMPLETION_AUDIT.json](../../results/final_rsu8_hrw_campaign/FINAL_COMPLETION_AUDIT.json). This analysis describes **the measured implementation**, not a corrected or counterfactual HRW-PS result. C8, five validators, `f=1`, `QB=4/5`, the frozen evidence weights, and the 15-second case window remain the approved design.

## Conclusions and causal confidence

1. Normal-path attempted messages rise from **30.0183 to 45.4792 per case**, a **15.4610** increase using the report's unweighted mean of the 50 seed-level ratios. About **7.0055** comes from extra evidence-link attempts because HRW often selects a validator that did not observe the case; **8.4529** comes from ACK, status-query, and status-response attempts. Normal recovery contributes only about **0.0032** messages/case. PBFT and ledger traffic are practically unchanged. These are attempted transport messages, including retries and failed deliveries. [Communication breakdown](../../results/final_rsu8_hrw_campaign/FINAL_COMMUNICATION_BREAKDOWN.csv), [architecture summary](../../results/final_rsu8_hrw_campaign/FINAL_ARCHITECTURE_SUMMARY.csv).
2. A **specific recovery implementation defect** contributes to the fault Recall loss. In [distributed_extension.py](../../src/vpuft/architectures/distributed_extension.py), `activate_recovery` defines `evidence_response` in a loop, but `request_complete` closes over its name without binding it. When asynchronous requests complete, multiple response callbacks can use the *last source's evidence buffer*. The response message sender and byte size can be correct while the recovered evidence IDs are wrong. `setdefault` then repeatedly inserts the same last-source attestations. This is a Python late-binding closure defect, not an intrinsic property of HRW. See the saved witness below. It prevents a clean causal estimate of fault-tolerant HRW-PS from this frozen campaign.
3. The normal-path ACK/status exchange is **not necessary for cases whose progress is already known**. The current code schedules one status check after every delivered ACK and sends the query without checking `ctx["progress"]` or `ctx["finalization_started"]`. The source's `send_async` callback already observes modeled transport completion. A bounded check for genuinely absent progress is consistent with the approved specification; the recorded blanket normal-path exchange is an implementation/design mismatch. This conclusion does not imply that a distributed implementation can always dispense with transport receipts.
4. The fault loss occurs predominantly **before QE and PBFT**. Every matched A2 normal-to-fault lost true positive analyzed below became `insufficient_independent_evidence_diversity`, with no QE qualification or consensus record. Freshness expiry contributes in some cases but cannot explain the delivered-response witness, which has zero expired evidence. The tested 0.5× and 2× recovery timeouts changed latency, not Recall, messages, PDR, or Decision Availability. Conditional Decision Availability can remain 1.0 while pre-QE malicious opportunities are lost.

## Normal-path communication accounting

The comparison uses paired primary cells on identical traces; ratios below are **means of 50 per-cell messages/case values**, and component deltas are means of per-cell component ratios. The `all` summary contains 17,569 case rows per architecture. A1 attempted 509,567 messages; A2 attempted 782,294. The ratio of pooled totals is a different statistic and should not be substituted for the reported 30.02/45.48 values. [FINAL_COMMUNICATION_BREAKDOWN.csv](../../results/final_rsu8_hrw_campaign/FINAL_COMMUNICATION_BREAKDOWN.csv), raw `messages.json` under [cells](../../results/final_rsu8_hrw_campaign/cells/).

| Attempt type | A1/case | A2/case | A2−A1/case | Interpretation |
|---|---:|---:|---:|---|
| RSU evidence exchange | 27.039577 | 34.045042 | +7.005466 | More nonlocal forwarding; includes retransmissions |
| HRW evidence ACK | 0 | 2.812744 | +2.812744 | Routine per-source receipt |
| HRW status query | 0 | 2.818305 | +2.818305 | Routine scheduled progress check |
| HRW status response | 0 | 2.821915 | +2.821915 | Response to routine checks |
| HRW recovery request | 0 | 0.001499 | +0.001499 | Rare on normal cells |
| HRW recovery evidence | 0 | 0.001667 | +0.001667 | Rare on normal cells |
| PBFT pre-prepare + prepare + commit | 2.520986 | 2.521035 | +0.000049 | Essentially unchanged |
| Ledger replication and state recovery | 0.228230 | 0.229210 | +0.000980 | Essentially unchanged |
| Evidence validation bundle | 0.229485 | 0.227815 | −0.001670 | Slightly fewer sends |

The overall mean-byte cost increases from **28,014.4102 to 33,772.7770 bytes/case** (**+5,758.3667**). Component increases are evidence **+4,931.848**, ACK **+270.023**, query **+270.557**, response **+270.904**, recovery request **+0.192**, recovery evidence **+19.561**, PBFT **+0.027**, and ledger **+1.098** bytes/case; evidence bundle decreases **5.842** bytes/case. Component rounding and different report aggregation may prevent a printed sum matching the total to its last decimal. These are attempted bytes, not unique delivered payload. [Communication breakdown](../../results/final_rsu8_hrw_campaign/FINAL_COMMUNICATION_BREAKDOWN.csv).

Evidence forwarding has a structural reason. A1 `first_observer_then_hash` chooses the earliest validator observer when one exists ([distributed_extension.py](../../src/vpuft/architectures/distributed_extension.py)); evidence at that validator stays local. A2 ranks validators by the subject's deterministic HRW score, independent of the current observer set ([hrw_ps.py](../../src/vpuft/architectures/hrw_ps.py)); only evidence already at the chosen primary stays local. Across the 50 primary cells, A1 evidence attempts comprise **448,490 initial sends + 9,277 retries**, while A2 has **573,792 initial sends + 11,745 retries**. Thus **125,302 of the 127,770 additional evidence attempts are initial sends**; retries account for 2,468. The raw transport messages support this split. HRW's stable subject mapping is an architectural choice; the per-source control exchange is an implementation choice.

In the 50 normal A2 cells, there are **48,254 ACK attempts, 48,319 status-query attempts, 48,389 status-response attempts, 7 recovery activations, and 3 recorded false activations**. Status-query sends occur after window closure (earliest about 0.144 s later); **34,746 query attempts follow a saved QE evaluation**, and **1,949 occur after committed finalization**. Thus the current guard is insufficient even for already progressed cases. In [distributed_extension.py](../../src/vpuft/architectures/distributed_extension.py), `forwarding_done` schedules a check on every delivered ACK, and `send_status_query` checks only `recovery_active`. These counts include retries and must not be interpreted as unique queries or unique cases.

## Fault-profile Recall and the saved recovery witness

The fault campaign uses four shared seeds at densities 20 and 100, with `rsu-1` as the faulted coordinator function. The same physical trace does **not** mean A1 and A2 expose the same cases to that fault: A1 maps 101 cases at density 20 and 361 at density 100 to `rsu-1`; A2 maps 93 and 492. The target sets contain **0 and 12 malicious A1 cases**, versus **14 and 62 malicious A2 cases**, respectively. The differing assignment is part of the architecture's exposure and limits an isolated recovery-mechanism comparison. [Fault metrics](../../results/final_rsu8_hrw_campaign/FINAL_METRICS_BY_SEED.csv), saved `cases.json` and `decisions.json` in [cells](../../results/final_rsu8_hrw_campaign/cells/).

| Density | Architecture/profile | Pooled TP/FN | Mean seed Method B Recall | Relative to matched normal |
|---:|---|---:|---:|---|
| 20 | A1 or A2 normal, same four seeds | 27/8 | 0.774306 | reference |
| 20 | A1 crash, ACK-then-stall, or transient | 27/8 | 0.774306 | no measured change |
| 20 | A2 crash | 22/15 | 0.611742 | lower |
| 20 | A2 ACK-then-stall or transient | 23/14 | 0.642992 | lower |
| 100 | A1 or A2 normal, same four seeds | 120/46 | 0.725031 | reference |
| 100 | A1 crash or ACK-then-stall | 120/55 | 0.689802 | lower |
| 100 | A1 transient | 120/46 | 0.725031 | no measured change |
| 100 | A2 crash, ACK-then-stall, or transient | 104/75 | 0.584915 | lower |

The A1 density-100 crash/stall TP total remaining at 120 does **not** imply unchanged individual decisions: three previously detected cases are lost and three later cases become TP after changed terminal-state timing; Method B's denominator rises from 166 to 175. A1 density-20 has no malicious fault-target cases in these four seeds. A2 loses **22 matched normal true positives** under crash (5 at density 20, 17 at 100) and **21** under each of ACK-then-stall and transient delay (4 and 17). All such lost TPs had `rsu-1` as original HRW primary, failed the independent-evidence diversity gate, and never produced a QE-qualified or PBFT consensus record in the fault cell. The comparisons are paired by density, seed, trace and case ID. [Saved cases, qualifications, decisions and consensus](../../results/final_rsu8_hrw_campaign/cells/).

**Direct witness.** At density 100, seed 710001, ACK-then-stall, case `case-urban_roundabout-710001-veh_020-w0001`, the normal A2 run has 32 arrived attestations and a committed revocation. The fault run has 32 attempted but only **2 arrived**, then QE at time **30.18330381643322 s** fails `insufficient_independent_evidence_diversity`; `expired_evidence=0`. Three recovery requests and three evidence responses were delivered, from `rsu-1`, `rsu-5`, and `rsu-7`. Their response sizes are **1,408, 10,560, and 10,560 bytes**, encoding **2, 15, and 15 buffered attestations** at 704 bytes each. The saved case source groups likewise contain 2+15+15 attestations. Yet the saved arrived evidence consists only of the **two `rsu-1` attestations**. This is consistent with every asynchronous response callback resolving the loop's last `evidence_response` function, which inserts the last source buffer, and inconsistent with transport failure or expiry alone. [Source callback](../../src/vpuft/architectures/distributed_extension.py), raw `messages.json`, `cases.json`, `evidence.json`, `qualifications.json`, and `decisions.json` in [cells](../../results/final_rsu8_hrw_campaign/cells/). The exact contribution of this defect to aggregate Recall cannot be identified without a separate corrected run; no correction was executed here.

As a broader consistency check, among cases with delivered, source-distinct recovery responses, the saved number of arrived attestations is below the distinct delivered response payload units in **417/492 density-100 ACK-stall cases**, **341/461 density-100 crash cases**, and **77/92 density-20 ACK-stall cases**; transient-delay counts equal ACK-stall, while density-20 crash is **68/85**. These comparisons are lower-bound payload checks, not exact duplicate or lost-attestation rates; standby-local evidence would increase the expected arrivals. They strongly support that the witness is systematic. [Raw fault cells](../../results/final_rsu8_hrw_campaign/cells/).

**Timing and other mechanisms.** The frozen delivery and progress timeouts are **0.094 s and 0.144 s**, respectively, with a 15 s case window ([EFFECTIVE_CONFIGS.json](../../results/final_rsu8_hrw_campaign/EFFECTIVE_CONFIGS.json), [RECOVERY_TIMEOUT_CALIBRATION.md](RECOVERY_TIMEOUT_CALIBRATION.md)). Status checking can start at window close +0.144 s; the witness's QE evaluation is at close +0.1833 s. Crash/stall suppresses primary coordinator readiness, while transient return is scheduled at close +0.288 s, allowing the status path to activate standby first. The eight transient-delay and ACK-then-stall cells have identical saved TP/TN/FP/FN, messages, bytes, P95, PDR, ledger blocks, and fixed-opportunity detection. They do not provide independent evidence of a distinct transient behavior in this configuration. Evidence expiration exists in A2 fault outputs (for example, density-100 crash 403 and ACK-stall 376 expired attestations over four seeds), and some lost TP cases expire evidence; it is **not sufficient** to explain the zero-expiry witness or all losses. No lost matched TP reached PBFT, so consensus quorum failure is not the proximate cause. The conditional Decision Availability denominator excludes pre-QE failures; fixed-opportunity detection/protection also decline, confirming substantive loss on a fixed denominator. [Fault cells](../../results/final_rsu8_hrw_campaign/cells/), [fixed opportunities](../../results/final_rsu8_hrw_campaign/FINAL_FIXED_OPPORTUNITIES.csv).

On the four shared fault seeds, density-20 fixed-opportunity detection/protection is **715/1700 and 466/1700** for normal A1/A2 and faulted A1, versus **540/1700 and 365/1700** for A2 crash or **555/1700 and 371/1700** for A2 stall/transient. At density 100, normal A1/A2 is **3020/7642 and 2592/7642**; A2 under all three faults is **2427/7642 and 2054/7642**. A1 crash/stall is **3099/7642 detected and 2457/7642 protected**; its higher detected count coexists with lower protection and changed terminal timing, so it is not evidence of security improvement. [Fixed opportunities](../../results/final_rsu8_hrw_campaign/FINAL_FIXED_OPPORTUNITIES.csv).

Across the eight A2 fault cells per profile, saved counters report **585 recovery activations** per profile; the recovered-attestation counter is **8,896** for crash and **9,017** for stall or transient. These are the values recorded by the existing (defective) callback path, **not** a proven recovery-success rate. Normal A2 primary cells report seven activations, three classified false. [Coordinator recovery CSV](../../results/final_rsu8_hrw_campaign/FINAL_COORDINATOR_RECOVERY.csv).

The approved recovery-timeout sensitivity spans **0.5× and 2×** reference. Within that range, every profile-density group has **zero paired change in Recall, messages/case, PDR, and Decision Availability**. P95 latency changes, as shown in the full tables below. This is evidence against timeout value being the measured security-loss driver within the tested interval; it does not identify what would happen outside it. Freshness sensitivity was run under normal conditions, not crossed with fault profiles, so its interaction with fault recovery cannot be isolated from the campaign. [Sensitivity aggregates](../../results/final_rsu8_hrw_campaign/FINAL_SENSITIVITY_AGGREGATES.csv).

## Two unresolved audit gaps

The [completion audit](../../results/final_rsu8_hrw_campaign/FINAL_COMPLETION_AUDIT.json) lists 18 PASS and two BLOCKED requirements. **Exact per-activation recovery success and latency** cannot be reconstructed: [FINAL_COORDINATOR_RECOVERY.csv](../../results/final_rsu8_hrw_campaign/FINAL_COORDINATOR_RECOVERY.csv) counts activations and recovered attestations, and transport events have message times, but there is no unique activation ID, trigger timestamp, and linked outcome for *every* activation; some activations have no request/response pair. Message round-trip times for a subset are not the requested per-activation metric. **Exact duplicate arrival and processing rates** cannot be reconstructed: raw case input has attestation IDs, but saved transport attempts lack per-attestation payload IDs, and `evidence.json` is after collection/deduplication without a pre-dedup arrival/processing event stream. Neither a zero rate nor an inferred denominator is defensible. The saved artifact inventory has no separate activation/arrival/dedup event log; historical input traces cannot supply runtime coordinator events. These gaps cannot be closed without new instrumentation and separately generated data. Existing Dataset C remains valid for its recorded metrics, but those two metrics stay BLOCKED.

## Classification and proposed next step (not executed)

| Classification | Finding | Evidence and limit |
|---|---|---|
| Implementation defect | Late-bound recovery response callback can recover the wrong source buffer | Code and delivered-response witness; aggregate causal share needs corrected run |
| Implementation/design mismatch | Normal ACK-triggered status query/response sent even after progress/finalization | Callback guards and saved post-QE/post-finalization queries; a bounded unresolved-case check still needs evaluation |
| Architectural limitation | HRW primary is often not an observer, increasing forwarding; standby has no normal evidence replica and recovery depends on source availability/time | Initial-send split and approved protocol; a malicious coordinator can also acknowledge and omit evidence |
| Exposure/confound | Fixed fault to `rsu-1` affects different case and malicious-case sets in A1 and A2 | Paired traces but different assignments; prevents pure recovery-mechanism attribution |
| Experimentally supported | A2 normal messages/bytes are higher; fault Recall and fixed-opportunity protection lower in these tested cells; normal A1/A2 security is the same at aggregate primary level | Frozen 582 cells, tables below; do not generalize beyond design and fault seeds |
| Unresolved measurement | Exact recovery success/latency and duplicate rates | No linked event instrumentation in saved outputs |

**Smallest useful separately versioned diagnostic proposal, requiring explicit approval before any execution:** create an isolated `diagnostic/hrw-ps-recovery-v2` code/config/result identity, preserving Dataset C and its commit. First add a deterministic directed test with at least three source buffers, delivered responses, and asserted union of AttestationIDs; capture activation ID/time, trigger, source response IDs, pre-dedup arrivals, processed IDs, outcome, and latency. Review a minimal closure-binding correction and a status check guard without changing scientific weights, thresholds, C8, `QB`, traces, or the approved matrix. Then, if approved, run **16 diagnostic cells** (A1/A2 × densities 20/100 × one predeclared shared seed 710001 × normal/crash/ACK-stall/transient), one worker with the existing RAM/disk gate and immutable shared traces. This is a mechanism check, **not** a substitute for Dataset C or a statistically powered new campaign. A later separately approved replication would be needed to quantify corrected population-level fault effects or fill the two audit metrics across the original 582-cell design. No corrective test or cell has been run for this analysis.

## Appendix: complete frozen numerical results

The following tables are transcribed programmatically from the saved final CSVs, with display rounding only. `Δ` is the saved paired mean difference from the matching frozen reference cell, not a recomputed difference of rounded table entries. `NA` means the CSV's denominator was undefined. The machine-readable files retain full precision and every cell identity/hash.

### Primary: security by density (50 seeds per architecture)

TP/TN/FP/FN and pooled rates use pooled cases; mean Recall/F1/MCC average the seed-level values. All five densities and A0/A1/A2 are shown. [Source CSV](../../results/final_rsu8_hrw_campaign/FINAL_ARCHITECTURE_SUMMARY.csv).

| Density | Arch | Seeds | TP | TN | FP | FN | Recall pooled | Recall mean | Precision pooled | FRR pooled | F1 mean | MCC mean | Fixed detect pooled | Fixed protect pooled |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 20 | A0 | 10 | 68 | 794 | 0 | 17 | 0.8000 | 0.8042 | 1.0000 | 0.00000 | 0.8892 | 0.8865 | 0.4395 | 0.2901 |
| 20 | A1 | 10 | 68 | 794 | 0 | 17 | 0.8000 | 0.8042 | 1.0000 | 0.00000 | 0.8892 | 0.8865 | 0.4395 | 0.2901 |
| 20 | A2 | 10 | 68 | 794 | 0 | 17 | 0.8000 | 0.8042 | 1.0000 | 0.00000 | 0.8892 | 0.8865 | 0.4395 | 0.2901 |
| 40 | A0 | 10 | 139 | 1582 | 0 | 22 | 0.8634 | 0.8665 | 1.0000 | 0.00000 | 0.9275 | 0.9241 | 0.4361 | 0.4333 |
| 40 | A1 | 10 | 140 | 1579 | 0 | 20 | 0.8750 | 0.8786 | 1.0000 | 0.00000 | 0.9344 | 0.9311 | 0.4432 | 0.4385 |
| 40 | A2 | 10 | 140 | 1579 | 0 | 20 | 0.8750 | 0.8786 | 1.0000 | 0.00000 | 0.9344 | 0.9311 | 0.4432 | 0.4385 |
| 60 | A0 | 10 | 193 | 2393 | 0 | 74 | 0.7228 | 0.7236 | 1.0000 | 0.00000 | 0.8391 | 0.8376 | 0.3817 | 0.4012 |
| 60 | A1 | 10 | 195 | 2387 | 0 | 69 | 0.7386 | 0.7392 | 1.0000 | 0.00000 | 0.8496 | 0.8474 | 0.3876 | 0.4066 |
| 60 | A2 | 10 | 195 | 2387 | 0 | 69 | 0.7386 | 0.7392 | 1.0000 | 0.00000 | 0.8496 | 0.8474 | 0.3876 | 0.4066 |
| 80 | A0 | 10 | 263 | 3141 | 1 | 78 | 0.7713 | 0.7717 | 0.9962 | 0.00032 | 0.8694 | 0.8658 | 0.4420 | 0.3799 |
| 80 | A1 | 10 | 264 | 3141 | 0 | 77 | 0.7742 | 0.7747 | 1.0000 | 0.00000 | 0.8728 | 0.8695 | 0.4454 | 0.3811 |
| 80 | A2 | 10 | 264 | 3141 | 0 | 77 | 0.7742 | 0.7747 | 1.0000 | 0.00000 | 0.8728 | 0.8695 | 0.4454 | 0.3811 |
| 100 | A0 | 10 | 308 | 3912 | 0 | 103 | 0.7494 | 0.7506 | 1.0000 | 0.00000 | 0.8568 | 0.8549 | 0.3906 | 0.3474 |
| 100 | A1 | 10 | 308 | 3912 | 0 | 103 | 0.7494 | 0.7506 | 1.0000 | 0.00000 | 0.8568 | 0.8549 | 0.3906 | 0.3474 |
| 100 | A2 | 10 | 308 | 3912 | 0 | 103 | 0.7494 | 0.7506 | 1.0000 | 0.00000 | 0.8568 | 0.8549 | 0.3906 | 0.3474 |
| all | A0 | 50 | 971 | 11822 | 1 | 294 | 0.7676 | 0.7833 | 0.9990 | 0.00008 | 0.8764 | 0.8738 | 0.4123 | 0.3752 |
| all | A1 | 50 | 975 | 11813 | 0 | 286 | 0.7732 | 0.7894 | 1.0000 | 0.00000 | 0.8805 | 0.8779 | 0.4155 | 0.3774 |
| all | A2 | 50 | 975 | 11813 | 0 | 286 | 0.7732 | 0.7894 | 1.0000 | 0.00000 | 0.8805 | 0.8779 | 0.4155 | 0.3774 |

### Primary: communication, latency, consensus, ledger, and availability

P95 pooled E2E is pooled across cases; P95 mean is the mean of seed-level P95s. PDR, attempted messages/bytes per case, overhead ratios and F1/MCC above are seed means. Decision Availability is shown as pooled and seed mean. The two reported overhead ratios are attempted consensus and ledger messages divided by all attempted transport messages. [Source CSV](../../results/final_rsu8_hrw_campaign/FINAL_ARCHITECTURE_SUMMARY.csv).

| Density | Arch | P95 E2E pooled ms | P95 E2E mean ms | PDR mean | Msgs/case mean | Bytes/case mean | QB overhead | Ledger overhead | Availability pooled | Availability mean |
|---|---|---|---|---|---|---|---|---|---|---|
| 20 | A0 | 14156.74 | 14156.36 | 0.9803 | 42.796 | 30128.7 | 0.0000 | 0.0000 | 1.0000 | 1.0000 |
| 20 | A1 | 14122.91 | 14115.12 | 0.9795 | 32.842 | 30017.8 | 0.0779 | 0.0070 | 1.0000 | 1.0000 |
| 20 | A2 | 14128.09 | 14114.06 | 0.9803 | 47.756 | 35105.8 | 0.0537 | 0.0049 | 1.0000 | 1.0000 |
| 40 | A0 | 14192.55 | 14192.34 | 0.9799 | 41.891 | 29491.4 | 0.0000 | 0.0000 | 1.0000 | 1.0000 |
| 40 | A1 | 14145.49 | 14141.95 | 0.9799 | 31.913 | 29671.5 | 0.0827 | 0.0075 | 1.0000 | 1.0000 |
| 40 | A2 | 14151.53 | 14141.52 | 0.9802 | 47.587 | 35373.2 | 0.0555 | 0.0051 | 1.0000 | 1.0000 |
| 60 | A0 | 14230.94 | 14230.87 | 0.9795 | 40.426 | 28459.7 | 0.0000 | 0.0000 | 1.0000 | 1.0000 |
| 60 | A1 | 14204.42 | 14196.89 | 0.9792 | 30.137 | 27918.5 | 0.0819 | 0.0075 | 1.0000 | 1.0000 |
| 60 | A2 | 14240.05 | 14177.94 | 0.9798 | 45.888 | 33783.2 | 0.0538 | 0.0049 | 1.0000 | 1.0000 |
| 80 | A0 | 14268.35 | 14270.53 | 0.9797 | 38.472 | 27084.1 | 0.0000 | 0.0000 | 1.0000 | 1.0000 |
| 80 | A1 | 14201.98 | 14194.92 | 0.9797 | 28.492 | 27714.8 | 0.0887 | 0.0080 | 1.0000 | 1.0000 |
| 80 | A2 | 14254.71 | 14185.69 | 0.9800 | 43.986 | 33716.2 | 0.0574 | 0.0052 | 1.0000 | 1.0000 |
| 100 | A0 | 14312.17 | 14311.08 | 0.9797 | 36.619 | 25780.0 | 0.0000 | 0.0000 | 1.0000 | 1.0000 |
| 100 | A1 | 14194.94 | 14184.65 | 0.9798 | 26.706 | 24749.5 | 0.0904 | 0.0082 | 1.0000 | 1.0000 |
| 100 | A2 | 14209.87 | 14181.07 | 0.9800 | 42.180 | 30885.5 | 0.0572 | 0.0052 | 1.0000 | 1.0000 |
| all | A0 | 14285.97 | 14232.24 | 0.9798 | 40.041 | 28188.8 | 0.0000 | 0.0000 | 1.0000 | 1.0000 |
| all | A1 | 14200.29 | 14166.71 | 0.9796 | 30.018 | 28014.4 | 0.0843 | 0.0076 | 1.0000 | 1.0000 |
| all | A2 | 14211.44 | 14160.06 | 0.9801 | 45.479 | 33772.8 | 0.0555 | 0.0050 | 1.0000 | 1.0000 |

The per-seed [metrics CSV](../../results/final_rsu8_hrw_campaign/FINAL_METRICS_BY_SEED.csv) additionally preserves P95 ledger consistency delay, consensus success rate where defined, safety violations, ledger blocks, fixed-opportunity counts, pre-QE failures, and every numerator/denominator. A0 has no PBFT consensus attempts, so its consensus success denominator is undefined rather than zero success. The [coordinator load CSV](../../results/final_rsu8_hrw_campaign/FINAL_COORDINATOR_LOAD.csv) preserves validator-level load. There were zero coordinator-election and announcement attempts in the recorded breakdown. Exact recovery and duplicate rates remain unavailable as explained above.

### All six one-factor sensitivities: all 116 aggregate groups

Each row represents the approved alternative at one density, architecture and (for timeout) fault profile. The 116 groups cover all **384 additional sensitivity cells**: freshness 48, required sources 48, PDR 48, margin 96, recovery timeout 64, and weights 80. The full-precision paired values are in [FINAL_SENSITIVITY_AGGREGATES.csv](../../results/final_rsu8_hrw_campaign/FINAL_SENSITIVITY_AGGREGATES.csv); all 384 single-cell values are in [FINAL_SENSITIVITY_SUMMARY.csv](../../results/final_rsu8_hrw_campaign/FINAL_SENSITIVITY_SUMMARY.csv). Delta recall, FRR, P95, messages, PDR, availability, detection, and protection are relative to each row's matched reference, with only the named factor changed.

| Factor | Level | Arch | Density | Fault | n | Recall | Delta recall | Delta FRR | Delta P95 ms | Delta msg/case | Delta PDR | Delta availability | Delta fixed detection | Delta fixed protection |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| freshness | 12s | A0 | 20 | normal | 4 | 0.6910 | -0.0833 | 0.00000 | 0.41 | 0.000 | 0.0000 | 0.0000 | -0.0618 | -0.0200 |
| freshness | 12s | A1 | 20 | normal | 4 | 0.6910 | -0.0833 | 0.00000 | -9.06 | -0.328 | -0.0001 | 0.0000 | -0.0618 | -0.0200 |
| freshness | 12s | A2 | 20 | normal | 4 | 0.6910 | -0.0833 | 0.00000 | -2.59 | -0.337 | 0.0001 | 0.0000 | -0.0618 | -0.0200 |
| freshness | 12s | A0 | 100 | normal | 4 | 0.7010 | -0.0240 | 0.00000 | 1.30 | 0.000 | 0.0000 | 0.0000 | -0.0230 | -0.0042 |
| freshness | 12s | A1 | 100 | normal | 4 | 0.7067 | -0.0183 | 0.00000 | -0.21 | -0.067 | -0.0001 | 0.0000 | -0.0132 | -0.0009 |
| freshness | 12s | A2 | 100 | normal | 4 | 0.7067 | -0.0183 | 0.00000 | 0.01 | -0.069 | -0.0000 | 0.0000 | -0.0132 | -0.0009 |
| freshness | 30s | A0 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| freshness | 30s | A1 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| freshness | 30s | A2 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| freshness | 30s | A0 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| freshness | 30s | A1 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| freshness | 30s | A2 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | +0.05 | A0 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | +0.05 | A1 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | +0.05 | A2 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | +0.05 | A0 | 100 | normal | 4 | 0.6957 | -0.0293 | 0.00000 | 0.69 | 0.000 | 0.0000 | 0.0000 | -0.0263 | -0.0236 |
| margin | +0.05 | A1 | 100 | normal | 4 | 0.7059 | -0.0192 | 0.00000 | -6.64 | -0.045 | -0.0000 | 0.0000 | -0.0171 | -0.0158 |
| margin | +0.05 | A2 | 100 | normal | 4 | 0.7059 | -0.0192 | 0.00000 | 0.05 | -0.047 | 0.0000 | 0.0000 | -0.0171 | -0.0158 |
| margin | +0.10 | A0 | 20 | normal | 4 | 0.6875 | -0.0868 | 0.00000 | 0.61 | 0.000 | 0.0000 | 0.0000 | -0.1324 | -0.0353 |
| margin | +0.10 | A1 | 20 | normal | 4 | 0.6875 | -0.0868 | 0.00000 | -25.35 | -0.331 | -0.0000 | 0.0000 | -0.1324 | -0.0353 |
| margin | +0.10 | A2 | 20 | normal | 4 | 0.6875 | -0.0868 | 0.00000 | -18.06 | -0.333 | 0.0001 | 0.0000 | -0.1324 | -0.0353 |
| margin | +0.10 | A0 | 100 | normal | 4 | 0.6168 | -0.1082 | 0.00000 | 3.99 | 0.000 | 0.0000 | 0.0000 | -0.1118 | -0.0615 |
| margin | +0.10 | A1 | 100 | normal | 4 | 0.6168 | -0.1082 | 0.00000 | -54.08 | -0.275 | -0.0001 | 0.0000 | -0.1118 | -0.0615 |
| margin | +0.10 | A2 | 100 | normal | 4 | 0.6168 | -0.1082 | 0.00000 | -47.65 | -0.274 | -0.0001 | 0.0000 | -0.1118 | -0.0615 |
| margin | -0.05 | A0 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.05 | A1 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.05 | A2 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.05 | A0 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.05 | A1 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.05 | A2 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.10 | A0 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.10 | A1 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.10 | A2 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.10 | A0 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.10 | A1 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| margin | -0.10 | A2 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 0.95 | A0 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.07 | 1.259 | -0.0281 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 0.95 | A1 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 1.80 | 0.979 | -0.0285 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 0.95 | A2 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 3.05 | 1.435 | -0.0293 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 0.95 | A0 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.07 | 1.184 | -0.0306 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 0.95 | A1 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 28.25 | 0.852 | -0.0302 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 0.95 | A2 | 100 | normal | 4 | 0.7152 | -0.0098 | 0.00063 | 20.14 | 1.330 | -0.0304 | 0.0000 | -0.0053 | -0.0101 |
| pdr | 1.00 | A0 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | -0.40 | -0.821 | 0.0192 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 1.00 | A1 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | -2.39 | -0.651 | 0.0198 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 1.00 | A2 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | -0.48 | -0.890 | 0.0188 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 1.00 | A0 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | -0.753 | 0.0204 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 1.00 | A1 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | -0.68 | -0.557 | 0.0207 | 0.0000 | 0.0000 | 0.0000 |
| pdr | 1.00 | A2 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | -1.30 | -0.829 | 0.0196 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 0.5x | A2 | 20 | ack_then_stall | 4 | 0.6430 | 0.0000 | 0.00000 | -31.50 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 0.5x | A2 | 20 | coordinator_crash | 4 | 0.6117 | 0.0000 | 0.00000 | -17.62 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 0.5x | A2 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 0.5x | A2 | 20 | transient_delay | 4 | 0.6430 | 0.0000 | 0.00000 | -31.50 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 0.5x | A2 | 100 | ack_then_stall | 4 | 0.5849 | 0.0000 | 0.00000 | -70.20 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 0.5x | A2 | 100 | coordinator_crash | 4 | 0.5849 | 0.0000 | 0.00000 | -45.83 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 0.5x | A2 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 0.5x | A2 | 100 | transient_delay | 4 | 0.5849 | 0.0000 | 0.00000 | -70.20 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 2x | A2 | 20 | ack_then_stall | 4 | 0.6430 | 0.0000 | 0.00000 | 63.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 2x | A2 | 20 | coordinator_crash | 4 | 0.6117 | 0.0000 | 0.00000 | 35.25 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 2x | A2 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 2x | A2 | 20 | transient_delay | 4 | 0.6430 | 0.0000 | 0.00000 | 63.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 2x | A2 | 100 | ack_then_stall | 4 | 0.5849 | 0.0000 | 0.00000 | 140.40 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 2x | A2 | 100 | coordinator_crash | 4 | 0.5849 | 0.0000 | 0.00000 | 91.65 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 2x | A2 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recovery_timeout | 2x | A2 | 100 | transient_delay | 4 | 0.5849 | 0.0000 | 0.00000 | 140.40 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| required_sources | 1 | A0 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| required_sources | 1 | A1 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| required_sources | 1 | A2 | 20 | normal | 4 | 0.7743 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| required_sources | 1 | A0 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| required_sources | 1 | A1 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| required_sources | 1 | A2 | 100 | normal | 4 | 0.7250 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| required_sources | 3 | A0 | 20 | normal | 4 | 0.6694 | -0.1049 | 0.00000 | 0.61 | 0.000 | 0.0000 | 0.0000 | 0.0029 | -0.0388 |
| required_sources | 3 | A1 | 20 | normal | 4 | 0.6694 | -0.1049 | 0.00000 | 0.10 | -0.111 | -0.0000 | 0.0000 | 0.0029 | -0.0388 |
| required_sources | 3 | A2 | 20 | normal | 4 | 0.6694 | -0.1049 | 0.00000 | 0.20 | -0.109 | -0.0000 | 0.0000 | 0.0029 | -0.0388 |
| required_sources | 3 | A0 | 100 | normal | 4 | 0.6428 | -0.0823 | 0.00000 | 2.92 | 0.000 | 0.0000 | 0.0000 | -0.0110 | -0.0198 |
| required_sources | 3 | A1 | 100 | normal | 4 | 0.6428 | -0.0823 | 0.00000 | 18.07 | -0.208 | -0.0000 | 0.0000 | -0.0110 | -0.0198 |
| required_sources | 3 | A2 | 100 | normal | 4 | 0.6428 | -0.0823 | 0.00000 | 0.33 | -0.209 | 0.0000 | 0.0000 | -0.0110 | -0.0198 |
| weights | C:+0.20 | A0 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | C:+0.20 | A2 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | C:+0.20 | A0 | 100 | normal | 2 | 0.7625 | 0.0114 | 0.00000 | -0.74 | 0.000 | 0.0000 | 0.0000 | 0.0039 | 0.0005 |
| weights | C:+0.20 | A2 | 100 | normal | 2 | 0.7625 | 0.0114 | 0.00000 | -0.03 | 0.045 | 0.0000 | 0.0000 | 0.0039 | 0.0005 |
| weights | C:-0.20 | A0 | 20 | normal | 2 | 0.8264 | 0.0486 | 0.00000 | -0.13 | 0.000 | 0.0000 | 0.0000 | -0.0082 | 0.0176 |
| weights | C:-0.20 | A2 | 20 | normal | 2 | 0.8264 | 0.0486 | 0.00000 | -0.53 | 0.013 | -0.0003 | 0.0000 | -0.0082 | 0.0176 |
| weights | C:-0.20 | A0 | 100 | normal | 2 | 0.7398 | -0.0114 | 0.00000 | 0.43 | 0.000 | 0.0000 | 0.0000 | -0.0026 | -0.0016 |
| weights | C:-0.20 | A2 | 100 | normal | 2 | 0.7398 | -0.0114 | 0.00000 | 0.04 | -0.045 | -0.0000 | 0.0000 | -0.0026 | -0.0016 |
| weights | F:+0.20 | A0 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | F:+0.20 | A2 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | F:+0.20 | A0 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | F:+0.20 | A2 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | F:-0.20 | A0 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | F:-0.20 | A2 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | F:-0.20 | A0 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | F:-0.20 | A2 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | Q:+0.20 | A0 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | Q:+0.20 | A2 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | Q:+0.20 | A0 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | Q:+0.20 | A2 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | Q:-0.20 | A0 | 20 | normal | 2 | 0.6667 | -0.1111 | 0.00000 | 0.63 | 0.000 | 0.0000 | 0.0000 | -0.1765 | -0.0471 |
| weights | Q:-0.20 | A2 | 20 | normal | 2 | 0.6667 | -0.1111 | 0.00000 | -11.00 | -0.442 | 0.0000 | 0.0000 | -0.1765 | -0.0471 |
| weights | Q:-0.20 | A0 | 100 | normal | 2 | 0.7103 | -0.0409 | 0.00000 | 1.78 | 0.000 | 0.0000 | 0.0000 | -0.0563 | -0.0236 |
| weights | Q:-0.20 | A2 | 100 | normal | 2 | 0.7103 | -0.0409 | 0.00000 | -42.04 | -0.139 | 0.0000 | 0.0000 | -0.0563 | -0.0236 |
| weights | eta:+0.20 | A0 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | eta:+0.20 | A2 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | eta:+0.20 | A0 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | eta:+0.20 | A2 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | eta:-0.20 | A0 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | eta:-0.20 | A2 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | eta:-0.20 | A0 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | eta:-0.20 | A2 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | rho:+0.20 | A0 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | rho:+0.20 | A2 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | rho:+0.20 | A0 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | rho:+0.20 | A2 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | rho:-0.20 | A0 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | rho:-0.20 | A2 | 20 | normal | 2 | 0.7778 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | rho:-0.20 | A0 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| weights | rho:-0.20 | A2 | 100 | normal | 2 | 0.7512 | 0.0000 | 0.00000 | 0.00 | 0.000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |

### Complete margin-threshold matrix

The common shift applies to each **inferred** attack policy, never the ground-truth label. Benign remains 0.50. Replay and certificate tamper are included, and their cryptographic decisive pathway remains active. Frozen baseline thresholds were not changed. [Approved master plan](MASTER_PLAN.md), [single-cell CSV](../../results/final_rsu8_hrw_campaign/FINAL_SENSITIVITY_SUMMARY.csv).

| Inferred policy | −0.10 | −0.05 | Baseline | +0.05 | +0.10 |
|---|---|---|---|---|---|
| Position offset | 0.35 | 0.40 | 0.45 | 0.50 | 0.55 |
| Speed offset | 0.35 | 0.40 | 0.45 | 0.50 | 0.55 |
| Replay | 0.25 | 0.30 | 0.35 | 0.40 | 0.45 |
| Certificate tamper | 0.15 | 0.20 | 0.25 | 0.30 | 0.35 |
| Flood | 0.40 | 0.45 | 0.50 | 0.55 | 0.60 |
| False DENM | 0.40 | 0.45 | 0.50 | 0.55 | 0.60 |
| Mixed | 0.45 | 0.50 | 0.55 | 0.60 | 0.65 |

The next table gives **every one of the 96 additional margin cells**, including all three architectures, both densities and four shared seeds. Delta columns compare the matched baseline at identical trace hash. Recall is Method B; P95 is simulated E2E latency. Full-precision FRR, PDR, bytes, availability, fixed detection/protection, reference values and cell/trace IDs remain in the linked CSV.

| Shift | Density | Seed | Arch | Recall | Delta recall | FRR | Delta FRR | P95 ms | Delta P95 | Msg/case | Delta msg | Fixed detect | Delta detect | Availability |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| -0.10 | 20 | 710001 | A0 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14157.0 | 0.00 | 42.88 | 0.00 | 0.4659 | 0.0000 | 1.000 |
| -0.10 | 20 | 710001 | A1 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14116.2 | 0.00 | 32.95 | 0.00 | 0.4659 | 0.0000 | 1.000 |
| -0.10 | 20 | 710001 | A2 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14106.2 | 0.00 | 47.98 | 0.00 | 0.4659 | 0.0000 | 1.000 |
| -0.10 | 20 | 710002 | A0 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14156.8 | 0.00 | 43.45 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.10 | 20 | 710002 | A1 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14121.1 | 0.00 | 33.45 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.10 | 20 | 710002 | A2 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14107.9 | 0.00 | 48.50 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.10 | 20 | 710003 | A0 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14157.5 | 0.00 | 42.37 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| -0.10 | 20 | 710003 | A1 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14088.2 | 0.00 | 32.25 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| -0.10 | 20 | 710003 | A2 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14088.5 | 0.00 | 47.19 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| -0.10 | 20 | 710004 | A0 | 0.8750 | 0.0000 | 0.00000 | 0.00000 | 14156.0 | 0.00 | 42.71 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.10 | 20 | 710004 | A1 | 0.8750 | 0.0000 | 0.00000 | 0.00000 | 14130.7 | 0.00 | 32.92 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.10 | 20 | 710004 | A2 | 0.8750 | 0.0000 | 0.00000 | 0.00000 | 14134.3 | 0.00 | 45.53 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.10 | 100 | 710001 | A0 | 0.6818 | 0.0000 | 0.00000 | 0.00000 | 14312.1 | 0.00 | 36.94 | 0.00 | 0.4068 | 0.0000 | 1.000 |
| -0.10 | 100 | 710001 | A1 | 0.6818 | 0.0000 | 0.00000 | 0.00000 | 14194.1 | 0.00 | 26.97 | 0.00 | 0.4068 | 0.0000 | 1.000 |
| -0.10 | 100 | 710001 | A2 | 0.6818 | 0.0000 | 0.00000 | 0.00000 | 14225.2 | 0.00 | 42.57 | 0.00 | 0.4068 | 0.0000 | 1.000 |
| -0.10 | 100 | 710002 | A0 | 0.8205 | 0.0000 | 0.00000 | 0.00000 | 14308.6 | 0.00 | 37.15 | 0.00 | 0.4145 | 0.0000 | 1.000 |
| -0.10 | 100 | 710002 | A1 | 0.8205 | 0.0000 | 0.00000 | 0.00000 | 14210.0 | 0.00 | 27.26 | 0.00 | 0.4145 | 0.0000 | 1.000 |
| -0.10 | 100 | 710002 | A2 | 0.8205 | 0.0000 | 0.00000 | 0.00000 | 14171.9 | 0.00 | 42.98 | 0.00 | 0.4145 | 0.0000 | 1.000 |
| -0.10 | 100 | 710003 | A0 | 0.7073 | 0.0000 | 0.00000 | 0.00000 | 14313.1 | 0.00 | 37.05 | 0.00 | 0.3614 | 0.0000 | 1.000 |
| -0.10 | 100 | 710003 | A1 | 0.7073 | 0.0000 | 0.00000 | 0.00000 | 14173.0 | 0.00 | 26.96 | 0.00 | 0.3614 | 0.0000 | 1.000 |
| -0.10 | 100 | 710003 | A2 | 0.7073 | 0.0000 | 0.00000 | 0.00000 | 14172.8 | 0.00 | 41.62 | 0.00 | 0.3614 | 0.0000 | 1.000 |
| -0.10 | 100 | 710004 | A0 | 0.6905 | 0.0000 | 0.00000 | 0.00000 | 14313.9 | 0.00 | 36.34 | 0.00 | 0.3980 | 0.0000 | 1.000 |
| -0.10 | 100 | 710004 | A1 | 0.6905 | 0.0000 | 0.00000 | 0.00000 | 14179.3 | 0.00 | 26.34 | 0.00 | 0.3980 | 0.0000 | 1.000 |
| -0.10 | 100 | 710004 | A2 | 0.6905 | 0.0000 | 0.00000 | 0.00000 | 14177.6 | 0.00 | 42.02 | 0.00 | 0.3980 | 0.0000 | 1.000 |
| -0.05 | 20 | 710001 | A0 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14157.0 | 0.00 | 42.88 | 0.00 | 0.4659 | 0.0000 | 1.000 |
| -0.05 | 20 | 710001 | A1 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14116.2 | 0.00 | 32.95 | 0.00 | 0.4659 | 0.0000 | 1.000 |
| -0.05 | 20 | 710001 | A2 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14106.2 | 0.00 | 47.98 | 0.00 | 0.4659 | 0.0000 | 1.000 |
| -0.05 | 20 | 710002 | A0 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14156.8 | 0.00 | 43.45 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.05 | 20 | 710002 | A1 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14121.1 | 0.00 | 33.45 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.05 | 20 | 710002 | A2 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14107.9 | 0.00 | 48.50 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.05 | 20 | 710003 | A0 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14157.5 | 0.00 | 42.37 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| -0.05 | 20 | 710003 | A1 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14088.2 | 0.00 | 32.25 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| -0.05 | 20 | 710003 | A2 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14088.5 | 0.00 | 47.19 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| -0.05 | 20 | 710004 | A0 | 0.8750 | 0.0000 | 0.00000 | 0.00000 | 14156.0 | 0.00 | 42.71 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.05 | 20 | 710004 | A1 | 0.8750 | 0.0000 | 0.00000 | 0.00000 | 14130.7 | 0.00 | 32.92 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.05 | 20 | 710004 | A2 | 0.8750 | 0.0000 | 0.00000 | 0.00000 | 14134.3 | 0.00 | 45.53 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| -0.05 | 100 | 710001 | A0 | 0.6818 | 0.0000 | 0.00000 | 0.00000 | 14312.1 | 0.00 | 36.94 | 0.00 | 0.4068 | 0.0000 | 1.000 |
| -0.05 | 100 | 710001 | A1 | 0.6818 | 0.0000 | 0.00000 | 0.00000 | 14194.1 | 0.00 | 26.97 | 0.00 | 0.4068 | 0.0000 | 1.000 |
| -0.05 | 100 | 710001 | A2 | 0.6818 | 0.0000 | 0.00000 | 0.00000 | 14225.2 | 0.00 | 42.57 | 0.00 | 0.4068 | 0.0000 | 1.000 |
| -0.05 | 100 | 710002 | A0 | 0.8205 | 0.0000 | 0.00000 | 0.00000 | 14308.6 | 0.00 | 37.15 | 0.00 | 0.4145 | 0.0000 | 1.000 |
| -0.05 | 100 | 710002 | A1 | 0.8205 | 0.0000 | 0.00000 | 0.00000 | 14210.0 | 0.00 | 27.26 | 0.00 | 0.4145 | 0.0000 | 1.000 |
| -0.05 | 100 | 710002 | A2 | 0.8205 | 0.0000 | 0.00000 | 0.00000 | 14171.9 | 0.00 | 42.98 | 0.00 | 0.4145 | 0.0000 | 1.000 |
| -0.05 | 100 | 710003 | A0 | 0.7073 | 0.0000 | 0.00000 | 0.00000 | 14313.1 | 0.00 | 37.05 | 0.00 | 0.3614 | 0.0000 | 1.000 |
| -0.05 | 100 | 710003 | A1 | 0.7073 | 0.0000 | 0.00000 | 0.00000 | 14173.0 | 0.00 | 26.96 | 0.00 | 0.3614 | 0.0000 | 1.000 |
| -0.05 | 100 | 710003 | A2 | 0.7073 | 0.0000 | 0.00000 | 0.00000 | 14172.8 | 0.00 | 41.62 | 0.00 | 0.3614 | 0.0000 | 1.000 |
| -0.05 | 100 | 710004 | A0 | 0.6905 | 0.0000 | 0.00000 | 0.00000 | 14313.9 | 0.00 | 36.34 | 0.00 | 0.3980 | 0.0000 | 1.000 |
| -0.05 | 100 | 710004 | A1 | 0.6905 | 0.0000 | 0.00000 | 0.00000 | 14179.3 | 0.00 | 26.34 | 0.00 | 0.3980 | 0.0000 | 1.000 |
| -0.05 | 100 | 710004 | A2 | 0.6905 | 0.0000 | 0.00000 | 0.00000 | 14177.6 | 0.00 | 42.02 | 0.00 | 0.3980 | 0.0000 | 1.000 |
| +0.05 | 20 | 710001 | A0 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14157.0 | 0.00 | 42.88 | 0.00 | 0.4659 | 0.0000 | 1.000 |
| +0.05 | 20 | 710001 | A1 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14116.2 | 0.00 | 32.95 | 0.00 | 0.4659 | 0.0000 | 1.000 |
| +0.05 | 20 | 710001 | A2 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14106.2 | 0.00 | 47.98 | 0.00 | 0.4659 | 0.0000 | 1.000 |
| +0.05 | 20 | 710002 | A0 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14156.8 | 0.00 | 43.45 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| +0.05 | 20 | 710002 | A1 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14121.1 | 0.00 | 33.45 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| +0.05 | 20 | 710002 | A2 | 0.7778 | 0.0000 | 0.00000 | 0.00000 | 14107.9 | 0.00 | 48.50 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| +0.05 | 20 | 710003 | A0 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14157.5 | 0.00 | 42.37 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| +0.05 | 20 | 710003 | A1 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14088.2 | 0.00 | 32.25 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| +0.05 | 20 | 710003 | A2 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14088.5 | 0.00 | 47.19 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| +0.05 | 20 | 710004 | A0 | 0.8750 | 0.0000 | 0.00000 | 0.00000 | 14156.0 | 0.00 | 42.71 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| +0.05 | 20 | 710004 | A1 | 0.8750 | 0.0000 | 0.00000 | 0.00000 | 14130.7 | 0.00 | 32.92 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| +0.05 | 20 | 710004 | A2 | 0.8750 | 0.0000 | 0.00000 | 0.00000 | 14134.3 | 0.00 | 45.53 | 0.00 | 0.4824 | 0.0000 | 1.000 |
| +0.05 | 100 | 710001 | A0 | 0.6444 | -0.0374 | 0.00000 | 0.00000 | 14313.0 | 0.93 | 36.94 | 0.00 | 0.3728 | -0.0340 | 1.000 |
| +0.05 | 100 | 710001 | A1 | 0.6444 | -0.0374 | 0.00000 | 0.00000 | 14175.2 | -18.96 | 26.88 | -0.09 | 0.3728 | -0.0340 | 1.000 |
| +0.05 | 100 | 710001 | A2 | 0.6444 | -0.0374 | 0.00000 | 0.00000 | 14225.4 | 0.15 | 42.48 | -0.09 | 0.3728 | -0.0340 | 1.000 |
| +0.05 | 100 | 710002 | A0 | 0.8205 | 0.0000 | 0.00000 | 0.00000 | 14308.6 | 0.00 | 37.15 | 0.00 | 0.4145 | 0.0000 | 1.000 |
| +0.05 | 100 | 710002 | A1 | 0.8205 | 0.0000 | 0.00000 | 0.00000 | 14210.0 | 0.00 | 27.26 | 0.00 | 0.4145 | 0.0000 | 1.000 |
| +0.05 | 100 | 710002 | A2 | 0.8205 | 0.0000 | 0.00000 | 0.00000 | 14171.9 | 0.00 | 42.98 | 0.00 | 0.4145 | 0.0000 | 1.000 |
| +0.05 | 100 | 710003 | A0 | 0.6667 | -0.0407 | 0.00000 | 0.00000 | 14313.6 | 0.53 | 37.05 | 0.00 | 0.3248 | -0.0366 | 1.000 |
| +0.05 | 100 | 710003 | A1 | 0.7073 | 0.0000 | 0.00000 | 0.00000 | 14173.0 | 0.00 | 26.96 | 0.00 | 0.3614 | 0.0000 | 1.000 |
| +0.05 | 100 | 710003 | A2 | 0.7073 | 0.0000 | 0.00000 | 0.00000 | 14172.8 | 0.00 | 41.62 | 0.00 | 0.3614 | 0.0000 | 1.000 |
| +0.05 | 100 | 710004 | A0 | 0.6512 | -0.0393 | 0.00000 | 0.00000 | 14315.2 | 1.31 | 36.34 | 0.00 | 0.3635 | -0.0344 | 1.000 |
| +0.05 | 100 | 710004 | A1 | 0.6512 | -0.0393 | 0.00000 | 0.00000 | 14171.7 | -7.59 | 26.25 | -0.09 | 0.3635 | -0.0344 | 1.000 |
| +0.05 | 100 | 710004 | A2 | 0.6512 | -0.0393 | 0.00000 | 0.00000 | 14177.7 | 0.05 | 41.92 | -0.10 | 0.3635 | -0.0344 | 1.000 |
| +0.10 | 20 | 710001 | A0 | 0.6667 | -0.1111 | 0.00000 | 0.00000 | 14158.1 | 1.13 | 42.88 | 0.00 | 0.2894 | -0.1765 | 1.000 |
| +0.10 | 20 | 710001 | A1 | 0.6667 | -0.1111 | 0.00000 | 0.00000 | 14090.6 | -25.65 | 32.52 | -0.43 | 0.2894 | -0.1765 | 1.000 |
| +0.10 | 20 | 710001 | A2 | 0.6667 | -0.1111 | 0.00000 | 0.00000 | 14096.8 | -9.41 | 47.55 | -0.43 | 0.2894 | -0.1765 | 1.000 |
| +0.10 | 20 | 710002 | A0 | 0.6667 | -0.1111 | 0.00000 | 0.00000 | 14156.9 | 0.13 | 43.45 | 0.00 | 0.3059 | -0.1765 | 1.000 |
| +0.10 | 20 | 710002 | A1 | 0.6667 | -0.1111 | 0.00000 | 0.00000 | 14086.9 | -34.14 | 33.01 | -0.45 | 0.3059 | -0.1765 | 1.000 |
| +0.10 | 20 | 710002 | A2 | 0.6667 | -0.1111 | 0.00000 | 0.00000 | 14095.3 | -12.58 | 48.04 | -0.45 | 0.3059 | -0.1765 | 1.000 |
| +0.10 | 20 | 710003 | A0 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14157.5 | 0.00 | 42.37 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| +0.10 | 20 | 710003 | A1 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14088.2 | 0.00 | 32.25 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| +0.10 | 20 | 710003 | A2 | 0.6667 | 0.0000 | 0.00000 | 0.00000 | 14088.5 | 0.00 | 47.19 | 0.00 | 0.2518 | 0.0000 | 1.000 |
| +0.10 | 20 | 710004 | A0 | 0.7500 | -0.1250 | 0.00000 | 0.00000 | 14157.2 | 1.19 | 42.71 | 0.00 | 0.3059 | -0.1765 | 1.000 |
| +0.10 | 20 | 710004 | A1 | 0.7500 | -0.1250 | 0.00000 | 0.00000 | 14089.1 | -41.61 | 32.47 | -0.45 | 0.3059 | -0.1765 | 1.000 |
| +0.10 | 20 | 710004 | A2 | 0.7500 | -0.1250 | 0.00000 | 0.00000 | 14084.1 | -50.26 | 45.08 | -0.45 | 0.3059 | -0.1765 | 1.000 |
| +0.10 | 100 | 710001 | A0 | 0.5532 | -0.1286 | 0.00000 | 0.00000 | 14315.8 | 3.73 | 36.94 | 0.00 | 0.2586 | -0.1482 | 1.000 |
| +0.10 | 100 | 710001 | A1 | 0.5532 | -0.1286 | 0.00000 | 0.00000 | 14120.8 | -73.39 | 26.60 | -0.37 | 0.2586 | -0.1482 | 1.000 |
| +0.10 | 100 | 710001 | A2 | 0.5532 | -0.1286 | 0.00000 | 0.00000 | 14141.4 | -83.79 | 42.21 | -0.37 | 0.2586 | -0.1482 | 1.000 |
| +0.10 | 100 | 710002 | A0 | 0.7317 | -0.0888 | 0.00000 | 0.00000 | 14313.4 | 4.86 | 37.15 | 0.00 | 0.3404 | -0.0741 | 1.000 |
| +0.10 | 100 | 710002 | A1 | 0.7317 | -0.0888 | 0.00000 | 0.00000 | 14157.0 | -53.03 | 27.08 | -0.17 | 0.3404 | -0.0741 | 1.000 |
| +0.10 | 100 | 710002 | A2 | 0.7317 | -0.0888 | 0.00000 | 0.00000 | 14127.5 | -44.42 | 42.80 | -0.18 | 0.3404 | -0.0741 | 1.000 |
| +0.10 | 100 | 710003 | A0 | 0.6047 | -0.1027 | 0.00000 | 0.00000 | 14315.2 | 2.13 | 37.05 | 0.00 | 0.2465 | -0.1149 | 1.000 |
| +0.10 | 100 | 710003 | A1 | 0.6047 | -0.1027 | 0.00000 | 0.00000 | 14124.0 | -48.96 | 26.69 | -0.28 | 0.2465 | -0.1149 | 1.000 |
| +0.10 | 100 | 710003 | A2 | 0.6047 | -0.1027 | 0.00000 | 0.00000 | 14110.2 | -62.54 | 41.35 | -0.27 | 0.2465 | -0.1149 | 1.000 |
| +0.10 | 100 | 710004 | A0 | 0.5778 | -0.1127 | 0.00000 | 0.00000 | 14319.1 | 5.22 | 36.34 | 0.00 | 0.2878 | -0.1102 | 1.000 |
| +0.10 | 100 | 710004 | A1 | 0.5778 | -0.1127 | 0.00000 | 0.00000 | 14138.3 | -40.96 | 26.06 | -0.27 | 0.2878 | -0.1102 | 1.000 |
| +0.10 | 100 | 710004 | A2 | 0.5778 | -0.1127 | 0.00000 | 0.00000 | 14177.8 | 0.17 | 41.74 | -0.28 | 0.2878 | -0.1102 | 1.000 |

### Margin qualification pathways

Pathway counts aggregate the four seeds and two densities for each architecture/level, using the security system's inferred policy. They are counts of saved case-policy qualifications, not ground-truth attack frequencies. Exact per-policy/density/seed counts are in [FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv](../../results/final_rsu8_hrw_campaign/FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv).

| Shift | Arch | Crypto Only | Weighted Only | Both | Neither |
|---|---|---|---|---|---|
| -0.10 | A0 | 0 | 107 | 40 | 1952 |
| -0.10 | A1 | 0 | 107 | 40 | 1952 |
| -0.10 | A2 | 0 | 107 | 40 | 1952 |
| -0.05 | A0 | 0 | 107 | 40 | 1952 |
| -0.05 | A1 | 0 | 107 | 40 | 1952 |
| -0.05 | A2 | 0 | 107 | 40 | 1952 |
| baseline | A0 | 0 | 107 | 40 | 1952 |
| baseline | A1 | 0 | 107 | 40 | 1952 |
| baseline | A2 | 0 | 107 | 40 | 1952 |
| +0.05 | A0 | 0 | 104 | 40 | 1970 |
| +0.05 | A1 | 0 | 105 | 40 | 1964 |
| +0.05 | A2 | 0 | 105 | 40 | 1964 |
| +0.10 | A0 | 0 | 89 | 43 | 2032 |
| +0.10 | A1 | 0 | 89 | 43 | 2032 |
| +0.10 | A2 | 0 | 89 | 43 | 2032 |

### Primary: additional approved numerators and ledger diagnostics

The columns below complete the density-by-architecture comparison for saved consensus, ledger, QE and diagnostic metrics. Counts are sums over ten seeds; P95 ledger delay and consensus success are means of defined seed values. The primary [per-seed CSV](../../results/final_rsu8_hrw_campaign/FINAL_METRICS_BY_SEED.csv) is authoritative for additional byte-overhead and opportunity numerators. Conditional Decision Availability appears in the primary table above. A blank consensus-success denominator is shown as NA.

| Density | Arch | Cases | Security cases | Msg attempts | Byte attempts | Ledger blocks | Initial malicious QE | Pre-QE malicious | PBFT attempts | Consensus success mean | Safety violations | P95 ledger delay mean ms |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 20 | A0 | 1199 | 879 | 51312 | 36123648 | 68 | 68 | 17 | 0 | NA | 0 | 1.000 |
| 20 | A1 | 1199 | 879 | 39376 | 35983904 | 68 | 68 | 17 | 3066 | 1.000 | 0 | 14.409 |
| 20 | A2 | 1199 | 879 | 57258 | 42084224 | 68 | 68 | 17 | 3070 | 1.000 | 0 | 14.770 |
| 40 | A0 | 2387 | 1743 | 99992 | 70394368 | 139 | 139 | 22 | 0 | NA | 0 | 1.000 |
| 40 | A1 | 2387 | 1739 | 76175 | 70826208 | 140 | 140 | 20 | 6298 | 1.000 | 0 | 15.138 |
| 40 | A2 | 2387 | 1739 | 113587 | 84434912 | 140 | 140 | 20 | 6297 | 1.000 | 0 | 15.666 |
| 60 | A0 | 3554 | 2660 | 143672 | 101145088 | 193 | 193 | 74 | 0 | NA | 0 | 1.000 |
| 60 | A1 | 3554 | 2651 | 107108 | 99223040 | 195 | 195 | 69 | 8768 | 1.000 | 0 | 15.830 |
| 60 | A2 | 3554 | 2651 | 163080 | 120062752 | 195 | 195 | 69 | 8766 | 1.000 | 0 | 16.072 |
| 80 | A0 | 4695 | 3483 | 180625 | 127160000 | 264 | 263 | 78 | 0 | NA | 0 | 1.000 |
| 80 | A1 | 4695 | 3482 | 133772 | 130122464 | 264 | 264 | 77 | 11865 | 1.000 | 0 | 15.505 |
| 80 | A2 | 4695 | 3482 | 206513 | 158298304 | 264 | 264 | 77 | 11860 | 1.000 | 0 | 15.539 |
| 100 | A0 | 5734 | 4323 | 209978 | 147824512 | 308 | 308 | 103 | 0 | NA | 0 | 1.000 |
| 100 | A1 | 5734 | 4323 | 153136 | 141915712 | 308 | 308 | 103 | 13843 | 1.000 | 0 | 15.264 |
| 100 | A2 | 5734 | 4323 | 241856 | 177097472 | 308 | 308 | 103 | 13837 | 1.000 | 0 | 15.466 |

### Primary: communication by density and architecture

Attempted messages per case, means across **all ten cells** at each density, including zero for cells without a particular message type. A0 uses ATTESTATION_TO_SERVER; A1/A2 use RSU_EVIDENCE_EXCHANGE. PBFT combines PRE_PREPARE, PREPARE, and COMMIT. [Breakdown CSV](../../results/final_rsu8_hrw_campaign/FINAL_COMMUNICATION_BREAKDOWN.csv).

| Density | Arch | A0 server evidence | RSU evidence | ACK | Query | Response | Recovery | PBFT | Ledger | Validation bundle |
|---|---|---|---|---|---|---|---|---|---|---|
| 20 | A0 | 42.796 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| 20 | A1 | 0.000 | 29.821 | 0.000 | 0.000 | 0.000 | 0.000 | 2.558 | 0.229 | 0.234 |
| 20 | A2 | 0.000 | 35.735 | 2.983 | 3.001 | 2.996 | 0.014 | 2.561 | 0.234 | 0.231 |
| 40 | A0 | 41.891 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| 40 | A1 | 0.000 | 28.796 | 0.000 | 0.000 | 0.000 | 0.000 | 2.639 | 0.239 | 0.240 |
| 40 | A2 | 0.000 | 35.607 | 2.949 | 2.952 | 2.961 | 0.001 | 2.638 | 0.241 | 0.238 |
| 60 | A0 | 40.426 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| 60 | A1 | 0.000 | 27.219 | 0.000 | 0.000 | 0.000 | 0.000 | 2.467 | 0.226 | 0.226 |
| 60 | A2 | 0.000 | 34.440 | 2.843 | 2.841 | 2.851 | 0.000 | 2.466 | 0.225 | 0.222 |
| 80 | A0 | 38.472 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| 80 | A1 | 0.000 | 25.507 | 0.000 | 0.000 | 0.000 | 0.000 | 2.527 | 0.228 | 0.230 |
| 80 | A2 | 0.000 | 32.926 | 2.688 | 2.693 | 2.695 | 0.000 | 2.526 | 0.228 | 0.229 |
| 100 | A0 | 36.619 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| 100 | A1 | 0.000 | 23.855 | 0.000 | 0.000 | 0.000 | 0.000 | 2.414 | 0.219 | 0.219 |
| 100 | A2 | 0.000 | 31.517 | 2.601 | 2.604 | 2.606 | 0.001 | 2.413 | 0.219 | 0.218 |

