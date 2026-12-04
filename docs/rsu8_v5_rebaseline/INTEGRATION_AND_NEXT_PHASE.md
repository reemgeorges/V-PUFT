# Eight-RSU / five-validator integration on main

## Provenance and boundaries

- Main began at `a452ca103028f7a8d5feb397c1bc21c0c8d7e554` with twelve modified Chapter 5 / Method B files and three untracked candidates. The V5 worktree was at `944d65b15711c8a79b94b4355c27211148b30ac5` with three untracked logs/results. A timestamped external, SHA-256-verified copy of all eighteen files and original Git statuses/diffs is at `C:/Users/reemg/OneDrive/Desktop/master/6/_research_backups/vpuft_preintegration_20261204_133724`.
- The completed C8 study is `9db5b7ae9cd5bfc34a691b49d62e9154d57f7739`. It used four validators and quorum 3/4. Its completed outcomes remain a separate V4 study. Its report rejects promotion of C8 under the recorded communication and false-positive gates.
- This prospective V5 replay uses the completed study's *read-only* C6/C8 sensing archives. It writes under `results/rsu8_v5_rebaseline/`. It does not modify Dataset A/B, historical traces, or historical outcome tables.

## Primary configuration

All eight RSUs can generate observations. RSU-1 through RSU-5 vote and hold writable replicas; RSU-6 through RSU-8 are sensing-only. The PBFT-style simulator uses `f=1` and an explicit quorum of four out of five. Membership and epoch are included in signed vote payloads; the opt-in evidence-availability protocol reconciles announced reports before validator requalification. The latest V5 branch implementation supplies signed announcements, receipts, batch certificates, coordinator selection, and replica exclusion for sensing-only nodes. QE weights, policies, detector settings, and ground-truth inputs come from the frozen Dataset B effective configuration.

Decision Availability remains a separate evaluation metric. CPU is recorded for diagnosis only. The runner also records P95 E2E, messages per case, PDR, security counts, evidence diversity, consensus outcomes, and ledger metrics. Central C100 and Distributed use different simulated failure models; their availability fractions are descriptive, not deployment uptime claims.

## Bounded smoke result

The first archived C8 pair (density 20, seed 710001) completed for C100 and Distributed. Both used 121 runtime cases and recorded TP/FP/TN/FN `7/0/79/2`, with seven of seven qualified malicious cases committed. P95 E2E was 14,157 ms for C100 and 14,252 ms for Distributed. PDR was 0.9813 and 0.9804. Messages per case were 42.88 and 1,043.22 respectively; raw CPU was 7.81 s and 790.06 s. These two cells establish execution and expose the V5 protocol's high communication cost. They do not establish population performance or pass a resource gate.

The distributed row's measured host `wall_seconds` field is 10,978.719 s, inconsistent with the observed command-session duration. Do not use that host wall value for scientific comparison or throughput projection until the timing source is independently audited. Simulated P95 E2E is a separate metric.

## Known provenance limitation

The imported V4 C8 preservation manifest expects SHA-256 `296b8b7a658c9c168f4e9b9182a23f0431ad8a499781412b83e976a0b462ac49` for `results/urban_roundabout_campaign/combined/density_metrics_by_seed.csv`; the file at both current main and the C8 branch hashes to `0d208da0018df16e7a4e300d65d39556bc9712337021be44b8ec8fb15fad1797`. The old runner therefore rejects that frozen-input check. The mismatch is retained and detected, not silently rewritten. The new V5 replay hashes its actual Dataset B configuration and C8 trace manifest separately.

The V5 evidence-availability optimization study at `944d65b` rejected the tested transport cost reductions. The full V5 campaign should remain prospective until its communication budget and feasible runtime are reviewed. A single cell cannot authorize a revised resource threshold.

The pre-existing uncommitted Chapter 5 correction has one failing semantic check, `ablation_c_tradeoff`: its validator still expects numeric opportunity counts removed from the current prose. Those Chapter 5 files and the Word/PDF candidates remain in the main worktree and in the external backup. They are outside this V5 integration commit and should be reconciled separately against the official Method B tables before publication.

## Next full evaluation matrix (not launched)

| Stage | Layouts | Architectures | Densities | Seeds | Variants | New architecture cells |
|---|---|---|---|---|---|---:|
| Primary | C6, C8 | C100, Distributed | 20, 40, 60, 80, 100 | 710001–710010 | baseline | 200 |
| Sensitivity | C8 | C100, Distributed | 20, 100 | 710001–710004 | freshness 12/30 s; position sources 1/3; PDR 0.95/1.00 | 96 |
| Ablation | C8 | C100, Distributed | 20, 100 | 710001–710004 | report mass; no diversity gates | 32 |

The sensitivity and ablation stages reuse the eight baseline C8 pairs from primary. Maximum total is 328 new V5 architecture cells on the 50 existing paired trace inputs. The runner enforces a six-hour active wall-time cap, a 10 GB new-output cap, and a 20 GB free-space reserve at cell boundaries. Each stage has a distinct output directory and refuses to overwrite an existing one; `--resume` checks the archive and effective configuration before continuing.

From repository root in PowerShell, with the local virtual environment available:

```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
$manifest = 'C:\Users\reemg\OneDrive\Desktop\master\6\v10-rsu8-dual-architecture-2026-11-20\results\rsu8_rebaseline\TRACE_MANIFEST.json'
$python = 'C:\Users\reemg\OneDrive\Desktop\master\6\v10\.venv\Scripts\python.exe'
& $python -m scripts.run_rsu8_v5_rebaseline --stage primary --archive-manifest $manifest
& $python -m scripts.run_rsu8_v5_rebaseline --stage sensitivity --archive-manifest $manifest
& $python -m scripts.run_rsu8_v5_rebaseline --stage ablation --archive-manifest $manifest
```

If a stage stops after checkpointing, rerun its same command with `--resume` after auditing `RUN_CONTEXT.json` and the completed cell manifest. Do not start sensitivity or ablation until primary inputs and outputs are validated. Recompute the paired security and resource acceptance analysis for V5 before changing thesis claims.
