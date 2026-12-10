# Phase 0 status — final RSU8 HRW-PS study

## Workspace and preservation

- Workspace: `C:/Users/reemg/v10-final-hrw`.
- Branch: `research/final-rsu8-hrw-primary-standby`.
- Scientific baseline: `c1878e8d6bef7a44830d8b44d5f55d47d5810f3c` (confirmed as initial `HEAD`).
- Historical results, reports, traces, and project directories have not been edited by this phase.
- The V5 reference worktree contains uncommitted Chapter 5 changes and new research files. Integration must select reviewed source and test changes; copying its worktree wholesale would also import unrelated state.

## C8 archive verification

`scripts/verify_rsu8_trace_archive.py` independently streamed every file named by the frozen C8 `TRACE_MANIFEST.json`. It checked each gzip file's stored hash and length, decompressed hash and length, all plain-file hashes, and all generated scenario file hashes. The machine-readable result is `PHASE0_ARCHIVE_VERIFICATION.json`.

- Manifest SHA-256: `700de8600f0d6ec1fd71513b802694c9cbea75a30fdc4ed04baa69f1c5430a81`.
- Verified: 50 density-seed pairs, 100 layout traces, 800 gzip archives, 300 plain files, and 90 generated scenario files.
- Mismatches or missing files: **0**.
- The archive was read only. No trace was regenerated, moved, decompressed to disk, or rewritten.

## Remaining Phase 0 inputs and gate

The approved master specification for the 582-cell HRW-PS campaign was not present in this worktree, the named historical project directories, or the accessible Drive/Pages search results. Its exact cell matrix, HRW-PS behavior, validation gates, and output contract are needed before selectively integrating code or launching cells. The request for its path, link, or text is pending.

The host showed 1,271,404 KiB free physical memory during inspection. The earlier V5 runner requires at least 2 GiB before a cell. That V5 gate is historical context, not automatically the new specification's rule; no campaign cell has been started.

## 2026-12-10 continuation

The approved complete master specification was supplied and saved at `docs/final_research/MASTER_PLAN.md`. The prior trace verification result above was preserved without rerunning it. The remaining Phase 0 Git, local-file, and recovery audit is recorded in `docs/final_research/ARCHIVE_VERIFICATION_REPORT.md`; the specification-location blocker is resolved.
