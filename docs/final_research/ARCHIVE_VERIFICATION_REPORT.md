# Phase 0 archive verification report

**Result: PASS for the inspected historical references and local artifacts.** This report records verification already performed; the frozen C8 trace archive was not rehashed after the earlier successful check.

## Git and baseline

- The final research branch started at `c1878e8d6bef7a44830d8b44d5f55d47d5810f3c`.
- All seven authoritative commit IDs in `MASTER_PLAN.md` resolved as Git commits.
- All seven existing worktrees, local and remote-tracking branches, and tags were listed. No branch or worktree was created or deleted.
- `research_archive/final_research_20261210.bundle` contains 67 refs and passed `git bundle verify` as a complete-history bundle.
- Bundle SHA-256: `97d10440f84cbafdac08456c301db1538b494b1eecd5641b1bdf1ab6d2765d38` (248,351,204 bytes).
- A temporary no-checkout clone from that bundle yielded all seven required commits and the Dataset B effective configuration. Only the temporary recovery clone was then removed.

## Raw C8 archive

- Frozen manifest: `C:/Users/reemg/OneDrive/Desktop/master/6/v10-rsu8-dual-architecture-2026-11-20/results/rsu8_rebaseline/TRACE_MANIFEST.json`.
- Manifest SHA-256: `700de8600f0d6ec1fd71513b802694c9cbea75a30fdc4ed04baa69f1c5430a81`.
- The prior read-only streaming verification passed: 50 trace pairs, 100 C6/C8 layout traces, 800 gzip archives with both stored and decompressed hashes and byte counts, 300 plain files, and 90 generated scenario files. Zero failures. See [`../rsu8_hrw/PHASE0_ARCHIVE_VERIFICATION.json`](../rsu8_hrw/PHASE0_ARCHIVE_VERIFICATION.json).
- No raw trace was moved, overwritten, or regenerated.

## Local files outside Git

- The timestamped pre-integration backup at `C:/Users/reemg/OneDrive/Desktop/master/6/_research_backups/vpuft_preintegration_20261204_133724` retains 18 files. Each matched its backup manifest hash and byte count.
- The inventory recorded 1,221 changed or untracked files in the six historical worktrees, totaling 13,730,511,709 source bytes. The complete inventory and source hashes are in `ARCHIVE_INVENTORY.csv` and `ARCHIVE_SHA256_MANIFEST.json`.
- `research_archive/local_changes_20261210.zip` preserves those 1,221 files without altering their originals. ZIP SHA-256: `b39746115b7ef78990a71cdbba4c8c0cd5bbaaa00453d87e3873d6dadad2d265` (2,534,080,661 bytes). Every member passed ZIP CRC validation; first, middle, and last member streams passed recovered-content SHA-256 checks. See `LOCAL_CHANGES_RECOVERY_MANIFEST.json` for the member-to-source map.
- Free C: storage was 57,946,570,752 bytes before this archive stage and 54,735,867,904 bytes during the final integrity pass, above the 20 GB reserve.
- The Git bundle and local ZIP are intentionally Git-ignored local recovery assets; their SHA-256 values and paths are committed as compact provenance. They are not remote backups and must be retained with the workspace.

## Existing V5 run

- The V5 primary-original-evidence `RUN_MANIFEST.csv` has 143 completed architecture rows. The run is partial and remains a separate historical experiment.
- Its `supervisor.lock` was zero bytes and last modified on 2026-12-05. No Python runner process was visible before Phase 0 tooling began. No process was stopped and the historical lock and results were left untouched.
- The new Dataset C runner must use its own output tree and lock.

## Boundary

The inventory records current local files but does not convert partial V5 outcomes into Dataset C. The bundle covers Git history; the ZIP covers historical worktree changes. Neither archive was merged into the new scientific branch.
