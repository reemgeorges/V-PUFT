# Reuse gate for A0 and A1 in the final composite

**Result: PASS for reuse of the 324 preserved reference outputs.** No A0 or A1 cell was rerun for the final closure.

The original Dataset C verification reports 582/582 SHA-256 verified cells at simulation commit `96e874db0b5f0d9e091d8e22e54541ed7cda8e20`. Its manifest hash still matches that report. The final composite links exactly 170 A0 and 154 A1 cells to their original `cell_id`, output directory, source commit, trace hash, effective configuration hash, and `OUTPUT_SHA256.json` hash. A row-by-row check of the final and original `FINAL_METRICS_BY_SEED.csv` found **0 differences across 55 shared fields for all 324 reference rows**, including fixed-opportunity values.

The corrected 16-cell diagnostic independently reran eight A1 controls at density 20/100, seed 710001, normal and all three fault profiles. For those eight A1 cells, decisions, messages, consensus, evidence, and qualification files matched their frozen references exactly; all scientific metrics matched. The final communication change is gated by the HRW recovery path. The A0 centralized implementation is unchanged between the original and final code commits, and neither the frozen scientific configurations nor the C8 raw traces were altered.

This is evidence for reusing these *saved outputs* in the approved final composite. It is not a claim that A0/A1 were newly executed across all seeds under the final code commit. The manifest identifies the distinct source commits explicitly. The original A2 outputs affected by the callback defect are excluded from the final composite and remain preserved as historical Dataset C.

Sources: `results/final_rsu8_hrw_campaign/FINAL_CELL_VERIFICATION.json`, `results/final_rsu8_hrw_campaign/RUN_MANIFEST.csv`, `results/hrw_ps_recovery_diagnostic_v2/RUN_MANIFEST.csv`, `HRW_PS_DIAGNOSTIC_REPORT.md`, and `results/final_hrw_ps_closure_v1/RUN_MANIFEST_COMPOSITE.csv`.
