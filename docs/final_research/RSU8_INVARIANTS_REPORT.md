# RSU8 invariant check — static and lightweight validation

The fixed C8 file at `configs/final_rsu8/rsus_c8.json` has exactly the eight coordinates, reliability values, and administrative domains in `MASTER_PLAN.md` section 7. Its parsed JSON equals the archived C8 scenario's `rsus.json` in the previously verified density-20, seed-710001 trace source. The trace manifest records one common C8 RSU-file SHA-256 across all 50 trace pairs.

The final configuration construction is constrained to validators `rsu-1` through `rsu-5`, `f=1`, explicit `q=4`, and sensing-only `rsu-6` through `rsu-8`. Unit tests exercise the 4/5 quorum, reject 3/5, reject sensing-only validator overlap, and resolve exactly five writable replicas. The original four-validator configuration still resolves to 3/4 for historical tests.

The frozen Dataset B effective configuration is loaded from `results/urban_roundabout_campaign_corrected_final/effective_config.json`. Tests confirm its exact five weights, 15-second case window, and one required modality for Mixed. The RSU8 port has not modified this file or its weighting and qualification code.

**Pending dynamic gate:** replay the archived C8 inputs with the final five-validator configuration, confirm evidence from sensing-only RSUs reaches original QE, and compare all baseline outputs to the V5 `primary_original_evidence` profile. This requires the remaining selective replay/instrumentation port and a passing pre-cell resource check. The static checks above do not establish baseline equivalence.
