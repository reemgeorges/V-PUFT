# V-PUFT Final Methodology — English

## Study design

Scenario 5 Urban Roundabout used the frozen C8 layout, eight RSUs, five validators (RSU-1 to RSU-5), three sensing-only RSUs, f=1, QB=4/5, and a 15-second case window. Densities were 20, 40, 60, 80, 100 and seeds 710001–710010. All architectures shared 50 SHA-256 identified raw traces. The frozen effective evidence configuration and original Method B rules came from `results/urban_roundabout_campaign_corrected_final/effective_config.json` and the scientific baseline. Dataset B and historical archives were preserved.

## Architectures and intervention

A0 was centralized C100; A1 was the original distributed first-observer-then-hash coordinator; A2 used HRW-Based Primary–Standby Evidence Coordination. HRW ranks the five authorized validators by SHA-256 of canonical SubjectID and ValidatorID, with deterministic tie breaking. One primary collects normal attestations; the standby collects only after bounded delivery or progress failure. Source attestations retain their signatures, IDs, roots and timestamps. Original QE, requalification, PBFT-style consensus, trust state, and ledger rules were used in all relevant paths. HRW itself is not claimed as novel (Thaler and Ravishankar, 1998, DOI: 10.1109/90.663936).

## Campaign and analysis

The final composite has 150 primary, 48 coordinator fault, and 384 sensitivity results. It reuses 170 A0 and 154 A1 cells from the original SHA-256 verified Dataset C at commit `96e874db0b5f0d9e091d8e22e54541ed7cda8e20`, and introduces 258 corrected A2 cells from commit `fb3f752f87c3876143665126cece7097cc4a649c`. The six one-factor sensitivity sets are freshness (48), required sources (48), PDR (48), margin thresholds (96), recovery timeout (64), and evidence weights (80). Margin shifts apply uniformly to seven attack policies while benign stays at 0.50; Replay and Certificate Tamper are included. One worker wrote atomic hashed A2 results. The original 582-cell verification was preserved and the final 258 outputs were separately SHA-256 verified; the composite matches every C8 trace and effective configuration to its frozen source position.

Method B removes terminal already-revoked cases from TP/TN/FP/FN. Decision Availability is committed malicious revocations divided by initially QE-qualified malicious nonterminal cases; zero denominators are undefined and pre-QE failures are reported separately. Fixed Opportunity Detection and Protection use emitted malicious message IDs from raw archived traces. Communication counts all attempts, including dropped transmissions and retries, with per-case denominators. Pooled confusion metrics and pooled P95 are distinct from means of seed-level metrics. Comparisons pair density, seed and trace hash; 95% percentile intervals bootstrap ten paired seed differences within each density with 5,000 resamples. Intervals are descriptive under the tested seeds.

## Measured primary results

| Architecture | TP | FP | TN | FN | Method B recall | FRR | Fixed detection | Fixed protection | Messages/case | Bytes/case | Mean seed P95 ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A0 | 971 | 1 | 11822 | 294 | 76.76% | 0.008% | 41.23% | 37.52% | 40.04 | 28,188.79 | 14,232.24 |
| A1 | 975 | 0 | 11813 | 286 | 77.32% | 0.000% | 41.55% | 37.74% | 30.02 | 28,014.41 | 14,166.71 |
| A2 | 975 | 0 | 11813 | 286 | 77.32% | 0.000% | 41.55% | 37.74% | 39.84 | 33,231.32 | 14,160.06 |

Across the 50 paired primary traces, the final corrected A2 and preserved A1 produced Method B counts TP=975, FP=0, TN=11813, FN=286. A2 averaged 39.84 attempted messages and 33,231.32 bytes per case, versus 30.02 messages and 28,014.41 bytes for A1. The bounded progress-ACK change reduced A2 status traffic, but A2 retains greater normal communication cost than A1.

## Fault results

| Architecture | Fault | Cells | Mean seed recall | Messages/case | Decision availability | Pre-QE malicious cases |
| --- | --- | --- | --- | --- | --- | --- |
| A1 | ack_then_stall | 8 | 73.21% | 30.38 | 1.000 | 63 |
| A1 | coordinator_crash | 8 | 73.21% | 29.89 | 1.000 | 63 |
| A1 | transient_delay | 8 | 74.97% | 29.89 | 1.000 | 54 |
| A2 | ack_then_stall | 8 | 73.58% | 41.39 | 1.000 | 55 |
| A2 | coordinator_crash | 8 | 73.58% | 39.49 | 1.000 | 55 |
| A2 | transient_delay | 8 | 73.58% | 41.39 | 1.000 | 55 |

In the directed coordinator-function fault matrix, mean seed Method B recall was A2 73.58% versus A1 73.21% under crash; A2 73.58% versus A1 73.21% under ACK-then-stall; and A2 73.58% versus A1 74.97% under transient delay. These descriptive differences depend on the fixed fault target and four paired seeds per density. Pre-QE failures are separate from conditional Decision Availability. The simulator result is not a production Byzantine recovery proof.

## Sensitivity coverage

| Factor | Planned additional cells | Analyzed cells | Alternative levels |
| --- | --- | --- | --- |
| freshness | 48 | 48 | 2 |
| required_sources | 48 | 48 | 2 |
| pdr | 48 | 48 | 2 |
| margin | 96 | 96 | 4 |
| recovery_timeout | 64 | 64 | 2 |
| weights | 80 | 80 | 10 |

The full per-cell and aggregate results are in `FINAL_SENSITIVITY_SUMMARY.csv` and `FINAL_SENSITIVITY_AGGREGATES.csv`. Qualification pathways for the complete margin matrix are in `FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv`.

## Limits

- HRW is an existing ranking algorithm; the contribution is its integration and measurement in V-PUFT.
- Failure suspicion is not proof of failure. A malicious primary can acknowledge then selectively hide evidence; HRW-PS does not guarantee detection of all deliberate omissions.
- The simulator uses one finalization context per canonical case. This is not a distributed Byzantine locking or production PBFT view-change proof.
- Temporary duplicate work can occur during recovery. Recovery needs source evidence, time, and a sufficient validator quorum.
- Subject IDs are stable simulated certificate identities derived from traces. Real pseudonym rotation was not evaluated.
- The primary comparison covers one C8 Scenario 5 layout, the frozen detector and evidence settings, five validators, f=1, and QB=4/5. Generalization beyond these settings is untested.
- Paired bootstrap intervals use only ten seeds per density. Overlap or a zero-spanning interval is not evidence of equivalence.
- Messages and bytes count attempted transport transmissions including drops/retries. CPU and memory are diagnostic only. Undefined denominators remain undefined.
- The corrected A2 outputs record activation-level recovery and pre-dedup evidence events. Historical A0/A1 outputs lack this event-level instrumentation; their corresponding rates are unavailable rather than zero.
- Three normal-profile false activations occurred after a case had already finalized; their raw event records put the prior finalization before activation. Outcome latency is undefined for those activations and excluded from the reported mean, without altering raw records or recovery counts.
- A delivered progress ACK can suppress a redundant status check, but loss of that ACK can still cause bounded false suspicion. A malicious primary may lie about progress or selectively omit evidence.
