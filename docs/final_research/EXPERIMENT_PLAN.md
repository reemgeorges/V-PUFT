# Dataset C preregistered experiment plan

The approved design is in `MASTER_PLAN.md`; the machine-readable planned cells are in `results/final_rsu8_hrw_campaign/CAMPAIGN_SPEC.json`. These files define **planned work, not measured outcomes**.

## Frozen inputs and comparisons

- Scenario 5 Urban Roundabout, C8 only; 8 RSUs, validators RSU-1..5, sensing-only RSU-6..8, `f=1`, `q=4/5`.
- Density 20/40/60/80/100 and seeds 710001–710010 for the primary stage.
- A0: C100; A1: original distributed `first_observer_then_hash`; A2: HRW-PS. All use the same frozen evidence configuration and matching trace by density and seed.
- The 50 archived C8 trace records are referenced in `results/final_rsu8_hrw_campaign/TRACE_MANIFEST.json`; their parent archive passed the Phase 0 SHA-256 check. No SUMO regeneration is planned.
- Primary: `5 × 10 × 3 = 150` cells. Pair A0/A2 and A1/A2 by density, seed, and trace hash.
- Fault stage: first four seeds 710001–710004 fixed before Dataset C outcomes, densities 20/100, A1/A2, and coordinator crash, ACK then stall, transient delay: `2 × 2 × 4 × 3 = 48` cells.
- Sensitivity: six one-factor stages totaling 384 additional cells, as specified in `SENSITIVITY_PLAN.md`.
- Total: **582 planned cells**. The 150 baseline primary cells are reused as sensitivity references; no reference cell is duplicated solely to fill a matrix.

## Execution gates

1. Finish the selective RSU8 port and validate the clean baseline against V5 `primary_original_evidence` with matched C8 pilot inputs.
2. Freeze the clean baseline commit and `baseline-rsu8-original` reference.
3. Implement and test HRW-PS, including its documented omission limitation and one logical finalization context.
4. Measure delivery and progress latency in directed pilots; freeze the recovery timeout before campaign outcomes.
5. Validate each trace, effective configuration, code commit, and resource preflight before a cell. Record failed attempts and resume only compatible completed cells.
6. Analyze and report all valid cells; label missing or invalid cells explicitly. Do not claim 582-cell completion from the manifest alone.

The currently generated planned keys omit code commit and effective-configuration hash because those are not frozen yet. The execution runner must derive final cell IDs from the full identity tuple in `MASTER_PLAN.md` section 17 and refuse incompatible output reuse.
