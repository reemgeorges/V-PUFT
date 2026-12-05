# Phase 3: primary V5 baseline and resource gate

## Profiles and scientific claim

The prospective **`primary_original_evidence`** profile has eight sensing RSUs, validators RSU-1 through RSU-5, sensing-only RSU-6 through RSU-8, `f=1`, and resolved PBFT quorum **4/5**. It retains the historical `first_observer_then_hash` coordinator selection and signed-attestation sanitation followed by independent validator requalification. Relative to the frozen Dataset B effective configuration, the distributed extension changes only coordinator pool, membership epoch, and sensing-only IDs. Weights, QE policies, detector, attack truth, and other extension settings match the historical configuration. Decision Availability remains an evaluation metric.

The explicitly named **`signed_evidence_availability`** profile retains Phase 1's signed announcements, all-validator receipt dissemination, certificates, reconciliation, and canonical coordinator selection. It has the same five validators and QE/detector/weight configuration. The primary profile does **not** provide the same defense against a coordinator withholding known evidence: honest validators can independently requalify the bundle they receive, but without announcement receipts they cannot establish that all observed evidence was included. The signed extension can detect omission of evidence that was announced and certified; it cannot establish completeness of evidence never announced. The simulator lacks VIEW-CHANGE/NEW-VIEW and a complete Byzantine fault-tolerance proof. These profiles must be reported separately. The different coordinator policy also means a full-cell primary-versus-signed contrast does not isolate the availability protocol alone; Phase 2's canonical-coordinator control did that on a bounded subset.

The primary profile was configured by changing the V5 runner's default, not by changing the historical files or removing the signed extension. Existing Phase 1 signed results remain under `results/rsu8_v5_rebaseline/smoke/`. The first primary validation remains preserved under `primary_original_evidence/smoke/`; the authoritative final-source repeat is under `phase3_primary_final_validation/smoke/`. The first run used an intermediate runner revision before result-transfer timing was tightened. The final run's recorded runner SHA-256 matches the delivered source. Source/config/trace hashes are recorded. The Phase 2 audit explicitly selects the signed profile as its base so its archived contrasts remain reproducible.

## Frozen C8 density-20, seed-710001 full cell

Both C100 and Distributed ran all 121 cases with the parent-enforced 900-second cell cap. The saved trace SHA-256 is `41a52ce4acfa1180273da0bab4ac2982e05b64888c6d4ac82d20bd6c907f052`; the archive manifest SHA-256 is `700de8600f0d6ec1fd71513b802694c9cbea75a30fdc4ed04baa69f1c5430a81`. The table uses **121 input cases** for messages/case, while TP/FP/TN/FN excludes 33 post-revocation terminal windows and evaluates 88 eligible windows. The fixed opportunity denominator is 425 attack messages. These are cell results, not the historical C8 campaign aggregate Recall of 77.32%.

| Measure | Primary C100 | Primary Distributed | V4 Distributed reference | Signed V5 Distributed extension |
| --- | ---: | ---: | ---: | ---: |
| TP / FP / TN / FN | 7 / 0 / 79 / 2 | 7 / 0 / 79 / 2 | 7 / 0 / 79 / 2 | 7 / 0 / 79 / 2 |
| Precision / Recall | 1.0000 / 0.7778 | 1.0000 / 0.7778 | 1.0000 / 0.7778 | 1.0000 / 0.7778 |
| FRR / F1 / MCC | 0 / 0.8750 / 0.8710 | 0 / 0.8750 / 0.8710 | 0 / 0.8750 / 0.8710 | 0 / 0.8750 / 0.8710 |
| Fixed opportunity detection | 198/425 (46.59%) | 198/425 (46.59%) | 198/425 (46.59%) | 198/425 (46.59%) |
| Decision Availability | 7/7 | 7/7 | 7/7 | 7/7 |
| Messages/case | 42.8843 | **32.9504** | 32.9587 | 1,043.2231 |
| P95 E2E, ms | 14,157.01 | **14,116.23** | 14,119.63 | 14,252.39 |
| PDR | 0.98131 | **0.98194** | 0.98144 | 0.98043 |
| P95 ledger delay, ms | 1.00 | **18.90** | 15.38 | 16.91 |
| P95 consensus overhead, ms | 0 | **105.01** | 106.03 | 222.83 |
| Parent host elapsed, s, final-source repeat | **16.485** | **35.468** | historical host time not used | historical host time invalid |
| Peak child working set, MiB, final-source repeat | **273.93** | **275.76** | not remeasured | not reliably recorded |

The authoritative final-source pair wrote **3,317,463 bytes** in eight checkpoint files. The preliminary pair wrote 3,317,492 bytes and recorded 18.234/17.172 seconds for C100/Distributed; the different host timings further demonstrate run-to-run variation, while all scientific metrics in the table are identical. Both primary architectures produced seven consistent ledger blocks, zero consensus liveness failures, and zero modeled safety violations. CPU is diagnostic only.

The corrected one-cell benchmark also saved a second bounded density-20 C100 pilot (seed 710002): 119 decisions, 17.046 seconds parent elapsed, 286,748,672 bytes peak child working set, and **1,461,858 actual CSV output bytes**. It is a resource check, not a campaign result. The benchmark now saves the same seven per-cell CSV tables as the stage runner so future high-density pilot output sizes can be measured instead of inferred.

The full primary Distributed protocol audit counted **3,987 attempted transmissions**, **3,690,336 transmitted bytes**, and **72 retries**: RSU evidence exchange 3,618 attempts (2,547,072 bytes; 67 retries), evidence bundles 28 (996,352 bytes), PRE-PREPARE 28 (15,232 bytes), PREPARE 144 (50,688 bytes), COMMIT 141 (49,632 bytes), and ledger replication 28 (31,360 bytes). PBFT contributed 313 attempts. There were no optional availability announcements or receipts. The denominator is 5,092 original attestations, giving 0.783 attempted transmissions per original item; RSU evidence exchange is a distinct transport operation from the original attestation count.

The saved 121-case identity audit compares primary Distributed against primary C100, signed V5 Distributed, and the V4 Distributed reference. It found **no missing cases, truth/vehicle/trace mismatches, classification differences, or primary false-positive case IDs**. The primary-versus-signed and primary-versus-V4 comparisons also found no state or reason differences. Seven C100-versus-Distributed reason differences are the expected `evidence_qualified` versus `committed` finalization labels on the same seven revocations. The audit checked 313 PBFT messages: every sender and receiver belongs to RSU-1 through RSU-5. All seven actual committed outcomes had five prepare and five commit votes, meeting the resolved 4/5 quorum; their case IDs match the seven committed decisions. This verifies this trace, not all possible fault schedules.

## Bounded density-100 resource sample

The same frozen C8 seed 710001 was replayed once per architecture at density 100, **574 cases** each. These are resource probes, not campaign results and not used to rewrite thesis claims.

| Measure | C100 first / transfer-audited repeat | Distributed first / transfer-audited repeat |
| --- | ---: | ---: |
| Parent monotonic host elapsed | 87.234 / **154.172 s** | 90.250 / **144.266 s** |
| Independent parent performance clock | 87.216 / 154.170 s | 90.261 / 144.257 s |
| Child worker elapsed, diagnostic | 21.766 / 48.657 s | 27.156 / 53.266 s |
| OS peak child working set | 1,109,938,176 / 1,108,942,848 B | 1,075,343,360 / 1,074,089,984 B |
| Cases; TP/FP/TN/FN | 574; 30/0/393/14 | 574; 30/0/393/14 |
| Messages/case | 36.9408 | 26.9686 |
| Evidence diversity rows | 20,779 | 20,779 |

The repeat used the same seed and produced identical TP/FP/TN/FN and message totals. The runner was tightened between repeats so its 900-second deadline now covers result transfer and its peak memory sample occurs **after** serialization. The near-identical OS peak readings show that transfer did not materially raise this child's working-set peak. Parent clocks agree within each run, but elapsed time varied by **1.60–1.77×** on the same fixed input. The large parent-versus-worker difference includes process startup, frozen input preparation, result transfer, and possible host contention; the saved data do not isolate their shares. At inspections the host had about **16 GiB installed RAM** with free physical memory ranging from **0.56 GiB to about 3 GiB**. Low memory headroom and timing variability remain material resource risks; no single cause of the variation is proven. The current free C: space was about 71 GB, above the runner's 20 GB reserve.

## Campaign sizing and gate

`stage_cells` contains 20 C100 and 20 Distributed cells at each of densities 20, 40, 60, 80, 100 for the 200-cell primary stage. Sensitivity has 24 C100 and 24 Distributed cells at each of densities 20 and 100 (96 total). Ablation has eight of each architecture at each endpoint density (32 total). Each stage has a separate six-hour active cap, 900-second per-cell cap, 10 GB output cap, 20 GB free-space reserve, source/config/trace checks, and checkpoint/resume.

Using **observed endpoint parent times only**, a linear interpolation across density using the faster endpoint runs gives about **2.96 h primary**, **1.42 h sensitivity**, and **0.47 h ablation** (about **4.85 h total**). Using the slower observed pair at **both** endpoints gives about **4.87 h primary**, **2.34 h sensitivity**, and **0.78 h ablation** (about **7.98 h total**). A 25% allowance on that slower interpolation puts primary near **6.08 h**, beyond its six-hour cap. If every cell instead takes the slower observed density-100 time for its architecture, primary alone is about **8.29 h** and will stop at the cap; sensitivity and ablation would be about **3.98 h** and **1.33 h**. These are planning scenarios, not confidence bounds: only one seed per endpoint, baseline variants only, no measured intermediate densities, and no measured sensitivity or ablation runtimes. Per-cell output size was measured at density 20 only. Scaling its row sizes by the recorded 574/121 decision counts and 20,779/5,092 evidence-row counts suggests roughly **14 MB per density-100 C100/Distributed pair**, about **0.85 GB primary**, **0.41 GB sensitivity**, and **0.14 GB ablation**. These disk values are estimates, not high-density measured output. Cumulative CSV rewrites, background memory pressure, and variant effects can increase time and disk writes.

**Decision: the architecture and full density-20 baseline are verified; the complete campaign is not yet cleared for launch.** Host-time variation, occasionally low physical-memory headroom, and unmeasured variant/intermediate-density runtime are the blockers. Before launch, obtain at least 2 GiB available physical memory, then run bounded density-100 pilots for a high-cost sensitivity variant and an ablation variant, plus one density-60 pair, saving actual output size and checking parent clock agreement. Recalculate the per-stage budget with those results. The runner will stop safely if a cap is hit; it must not be bypassed to force a result.

Verification: the project regression suite passed **237 tests** with the required external trace fixture. The 15 original dirty Chapter 5/Method B files and candidates still match the timestamped pre-integration backup byte-for-byte; none is included in this phase's changes. The separate Chapter 5 `ablation_c_tradeoff` semantic failure was documented before Phase 3 and is not represented as passing. No historical manifest or result was rewritten.

## Exact next commands after prerequisites

Run from the main repository worktree in PowerShell. The trace manifest is read-only. Each benchmark output name must be unused.

```powershell
$python = 'C:\Users\reemg\OneDrive\Desktop\master\6\v10\.venv\Scripts\python.exe'
$manifest = 'C:\Users\reemg\OneDrive\Desktop\master\6\v10-rsu8-dual-architecture-2026-11-20\results\rsu8_rebaseline\TRACE_MANIFEST.json'
Get-CimInstance Win32_OperatingSystem | Select-Object FreePhysicalMemory
if ((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory -lt 2097152) { throw 'Wait for at least 2 GiB free physical memory before the pilots' }
& $python -m scripts.benchmark_rsu8_v5_primary_cell --archive-manifest $manifest --density 60 --seed 710001 --architecture C100 --output results/rsu8_v5_rebaseline/phase3_pilot_d60_c100.json
& $python -m scripts.benchmark_rsu8_v5_primary_cell --archive-manifest $manifest --density 60 --seed 710001 --architecture Distributed --output results/rsu8_v5_rebaseline/phase3_pilot_d60_distributed.json
& $python -m scripts.benchmark_rsu8_v5_primary_cell --archive-manifest $manifest --density 100 --seed 710002 --architecture Distributed --variant pdr_0.95 --output results/rsu8_v5_rebaseline/phase3_pilot_d100_pdr095.json
& $python -m scripts.benchmark_rsu8_v5_primary_cell --archive-manifest $manifest --density 100 --seed 710002 --architecture Distributed --variant ablation_C_no_diversity_gates --output results/rsu8_v5_rebaseline/phase3_pilot_d100_ablation_c.json
```

After validating those pilots and the required security/resource gates, the future full-stage commands are:

```powershell
& $python -m scripts.run_rsu8_v5_rebaseline --stage primary --profile primary_original_evidence --archive-manifest $manifest
& $python -m scripts.run_rsu8_v5_rebaseline --stage sensitivity --profile primary_original_evidence --archive-manifest $manifest
& $python -m scripts.run_rsu8_v5_rebaseline --stage ablation --profile primary_original_evidence --archive-manifest $manifest
```

If a stage stops after a checkpoint, inspect `RUN_CONTEXT.json` and its completed manifest, then repeat **only that stage** with `--resume`. Do not run sensitivity or ablation until primary has been validated. None of the 200/96/32-cell stages was launched in Phase 3. The frozen V4 preservation manifest's two stale hashes and the user's separate Chapter 5 `ablation_c_tradeoff` test failure remain open and unmodified.
