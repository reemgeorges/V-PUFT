# Baseline identification

The final research worktree is `C:/Users/reemg/v10-final-hrw` on `research/final-rsu8-hrw-primary-standby`. Its initial `HEAD` was exactly `c1878e8d6bef7a44830d8b44d5f55d47d5810f3c`, the approved original scientific baseline. No additional branch or worktree was created.

All seven full commit IDs in the master specification resolved locally as Git commits:

| Role | Commit | Git subject |
|---|---|---|
| Original scientific baseline | `c1878e8d6bef7a44830d8b44d5f55d47d5810f3c` | Add corrected Scenario 5 Method B Chapter 5 |
| Dataset B results | `0c0c10b3d6cbb2075e430a299e3c18cdf382320a` | results: add corrected final Scenario 5 campaign outputs |
| Corrected simulation code | `eabe3b33768e481baccb95a7571d1c4d38a75159` | fix: enforce terminal revocation and state-aware Scenario 5 metrics |
| Scientific evidence package | `ad6440a0023990a527846400ddba96376631a994` | Freeze corrected Scenario 5 Method B evidence package |
| Final Chapter 5 documentation | `a452ca103028f7a8d5feb397c1bc21c0c8d7e554` | docs(thesis): freeze Method B Chapter 5 Word PDF |
| RSU8 implementation reference | `27c5624f9e58e32c11dfad92f74e238e33b3f9fc` | Bound V5 campaign runs into resumable batches |
| Historical C6/C8 trace archive | `9db5b7ae9cd5bfc34a691b49d62e9154d57f7739` | docs(research): include complete RSU-8 resource metrics |

The historical trace branch is `research/rsu8-dual-architecture-2026-11-20`, checked out at the specified trace commit. The V5 reference worktree is checked out at the specified RSU8 commit. It also has uncommitted Chapter 5 files, research documents, scripts, and partial campaign outputs. Those are not part of the scientific baseline and must not be copied wholesale.

The baseline's `results/urban_roundabout_campaign_corrected_final/effective_config.json` contains the five exact weights in the master specification and the frozen `mixed` policy with one required modality. Its base PBFT configuration still names four validators; the final RSU8 five-validator, 4/5 quorum setting therefore requires selective integration, with the frozen evidence rules retained.

The earlier C8 archive hash verification is recorded in [`../rsu8_hrw/PHASE0_ARCHIVE_VERIFICATION.json`](../rsu8_hrw/PHASE0_ARCHIVE_VERIFICATION.json). It passed for 50 trace pairs and all named archive, plain, and generated scenario files. It was not repeated after receipt of the master specification.
