# V-PUFT — FINAL RESEARCH EXECUTION MASTER TASK

## Mission

Act as the lead research engineer responsible for completing the final V-PUFT research campaign, implementation, validation, scientific analysis, and deliverables.

Repository:

https://github.com/reemgeorges/V-PUFT

This is an execution task, not another architectural discussion.

The final scientific design has been approved.

Proceed autonomously through the defined phases, subject to validation gates, available resources, and authorized permissions.

Do not stop after producing a plan or implementing a small portion of the work. Continue through implementation, testing, experiment execution, analysis, and final reporting whenever the environment permits.

Do not repeatedly request user confirmation for routine implementation decisions already authorized by this specification.

If a genuine blocker prevents further progress, persist all completed work and provide the exact blocker and resume instructions.

---

# 1. FINAL ARCHITECTURAL DECISION

The final architecture is:

**V-PUFT with HRW-Based Primary–Standby Evidence Coordination (HRW-PS).**

Fixed infrastructure:

- Scenario 5 — Urban Roundabout.
- Layout C8.
- 8 RSUs.
- 5 Validators.
- 3 Sensing-only RSUs.
- Validators: RSU-1 through RSU-5.
- Sensing-only: RSU-6 through RSU-8.
- Fault budget f = 1.
- Byzantine quorum QB = 4/5.
- Case window = 15 seconds.
- Vehicle densities = 20, 40, 60, 80, 100.
- Seeds = 710001–710010.
- Original frozen evidence methodology.
- State-aware evaluation Method B.

Do not return to C6.

Do not reopen the RSU count optimization study.

Do not change validator membership, geographic layout, reliability values, administrative domains, or quorum to improve results.

The new research contribution being evaluated here is the simplified coordinator selection and recovery mechanism.

---

# 2. AUTHORITATIVE REFERENCES

Original Scientific Baseline:

c1878e8d6bef7a44830d8b44d5f55d47d5810f3c

Dataset B Results:

0c0c10b3d6cbb2075e430a299e3c18cdf382320a

Corrected Simulation Code:

eabe3b33768e481baccb95a7571d1c4d38a75159

Scientific Evidence Package:

ad6440a0023990a527846400ddba96376631a994

Final Chapter 5 Documentation:

a452ca103028f7a8d5feb397c1bc21c0c8d7e554

RSU8 Implementation Reference:

27c5624f9e58e32c11dfad92f74e238e33b3f9fc

Reference profile:

primary_original_evidence

Historical C6/C8 Trace Archive:

9db5b7ae9cd5bfc34a691b49d62e9154d57f7739

Historical trace branch:

research/rsu8-dual-architecture-2026-11-20

New final research branch:

research/final-rsu8-hrw-primary-standby

Verify these references directly from Git before proceeding.

---

# 3. NON-NEGOTIABLE RESEARCH INVARIANTS

Preserve the scientific behavior of:

- Evidence Weighting.
- Evidence Attestation Signatures.
- Evidence Provenance.
- Observation Root Aggregation.
- Correlation Suppression.
- Supporting and Opposing Evidence.
- Diversity Gate.
- Evidence Qualification QE.
- Byzantine Quorum QB.
- Validator Requalification.
- PBFT-style consensus.
- Blockchain Ledger.
- Trust State Machine.
- Terminal Revocation.
- Method B.
- Original attack policies.
- Original detector settings.
- Original attack generation logic.
- Original case-window semantics.

Do not modify Dataset B results.

Do not regenerate Dataset B.

Do not mix Dataset B, the historical C6/C8 study, V5 partial results, and Dataset C.

Do not use ground truth during coordinator assignment, evidence qualification, or security decisions.

Do not artificially improve metrics by changing denominators, excluding unsuccessful cases, reducing security requirements, or ignoring communication attempts.

Preserve failed and unfavorable experimental results.

---

# 4. PHASE 0 — ARCHIVE AND PROVENANCE AUDIT

Before cleaning the project:

1. Inspect all Git branches, tags, worktrees, active processes, local changes, untracked files, results, raw traces, and documentation.
2. Identify any active or paused V5 campaign.
3. Prevent conflicting execution with the new campaign. Gracefully checkpoint and stop only the obsolete V-PUFT runner when its identity and scope are verified.
4. Preserve all completed and partial historical results.
5. Create a recoverable Git Bundle containing the required historical references.
6. Preserve local files not represented in Git.
7. Preserve all raw traces and trace manifests.
8. Preserve seminar documents, committee notes, reports, Word/PDF files, and scientific evidence packages.
9. Generate SHA-256 manifests.
10. Test archive extraction and recovery.
11. Verify available storage before creating large duplicate archives.

Known historical local paths include:

C:\Users\reemg\OneDrive\Desktop\master\6\_research_backups\vpuft_preintegration_20261204_133724

C:\Users\reemg\OneDrive\Desktop\master\6\v10-rsu8-dual-architecture-2026-11-20\results\rsu8_rebaseline\TRACE_MANIFEST.json

Discover their actual locations if they have changed.

These paths may not exist in Codex Cloud. Do not assume local files are accessible from GitHub.

If required files are unavailable, document the missing items and continue with independent tasks that do not depend on them.

Required outputs:

- ARCHIVE_INVENTORY.csv
- ARCHIVE_SHA256_MANIFEST.json
- ARCHIVE_VERIFICATION_REPORT.md
- BASELINE_IDENTIFICATION.md

Do not use destructive Git history rewriting, force-push, indiscriminate deletion, or git reset --hard against the current working branch.

Do not delete historical remote branches.

Only exclude obsolete materials from the new active research branch after preservation has been verified.

---

# 5. PHASE 1 — CLEAN SCIENTIFIC BASELINE

Create the new research branch from the verified original scientific baseline.

Preserve the approved documentation and historical Dataset B outputs.

Selectively integrate the necessary RSU8 support from the V5 implementation reference.

Preserve:

- Explicit quorum configuration.
- Membership validation.
- Membership-bound vote signatures.
- Five-validator membership.
- Eight-RSU layout.
- Sensing-only separation.
- Five writable ledger replicas.
- State recovery.
- Decision Availability.
- Fixed Opportunity Evaluation.
- Communication byte accounting.
- Checkpoint and resume support.
- Resource monitoring.
- Child-process isolation.
- Provenance validation.

Review dependencies before porting any file.

Do not blindly cherry-pick entire experimental commits.

Create:

BUGFIX_PORTING_REGISTER.csv

For every transferred change, record:

- Source commit.
- Source file.
- Purpose.
- Destination.
- Scientific impact.
- Verification test.
- Whether original security behavior is preserved.

The frozen original scientific rules take precedence over experimental V5 defaults.

---

# 6. EXCLUDE ABANDONED DEVELOPMENT PATHS

Remove from the active execution path and archive where applicable:

- DCEAP.
- Exclusive Coordinator.
- Quorum-Certified Failover.
- Coordinator Terms.
- Coordinator Transfer Certificates.
- Fencing.
- Signed Evidence Indexes.
- Evidence Availability Announcements.
- All-validator Receipt Dissemination.
- Three-Validator Evidence Replication.
- SDEC-RR.
- Shared Multi-Proposer BFT redesign.
- Experimental QE changes.
- Abandoned coordinator security prototypes.
- Unapproved campaign profiles and obsolete reports.

Inspect actual code and dependencies before excluding files.

Do not assume every discussed design was implemented.

Preserve original evidence signatures and validator requalification.

Do not remove necessary membership-related security checks simply because they were introduced after the original baseline.

---

# 7. PHASE 2 — FIXED RSU8 CONFIGURATION

Use the verified C8 layout:

| RSU | X | Y | Reliability | Domain | Validator |
|---|---:|---:|---:|---:|---|
| RSU-1 | 0 | 145 | 0.960 | 1 | Yes |
| RSU-2 | 145 | 0 | 0.948 | 1 | Yes |
| RSU-3 | 0 | -145 | 0.936 | 2 | Yes |
| RSU-4 | -145 | 0 | 0.924 | 2 | Yes |
| RSU-5 | -150 | 500 | 0.912 | 3 | Yes |
| RSU-6 | 200 | -500 | 0.900 | 3 | No |
| RSU-7 | -500 | 150 | 0.900 | 3 | No |
| RSU-8 | 500 | -150 | 0.900 | 3 | No |

Verify against the authoritative layout configuration.

The consensus implementation must resolve QB to 4, not 3.

Do not rely on 2f+1 without checking the actual membership configuration.

Verify that sensing-only RSUs cannot vote or become writable ledger replicas.

They must remain able to contribute evidence.

Generate RSU8_INVARIANTS_REPORT.md.

---

# 8. FROZEN EVIDENCE CONFIGURATION

Load the actual frozen effective configuration from:

results/urban_roundabout_campaign_corrected_final/effective_config.json

Reference commit:

0c0c10b3d6cbb2075e430a299e3c18cdf382320a

Do not rely on ResearchConfig defaults.

Exact frozen weights:

C = 0.3652673861753211

rho = 0.16195260151983162

F = 0.06370517641034751

Q = 0.40608957775126925

eta = 0.0029852581432305157

Preserve the existing weighted evidence equation and full numerical precision.

Frozen attack policies:

| Attack | Roots | Sources | Zones | Modalities | Margin | Crypto decisive |
|---|---:|---:|---:|---:|---:|---|
| position_offset | 2 | 2 | 2 | 1 | 0.45 | false |
| speed_offset | 2 | 2 | 1 | 1 | 0.45 | false |
| replay | 1 | 1 | 1 | 1 | 0.35 | true |
| certificate_tamper | 1 | 1 | 1 | 1 | 0.25 | true |
| flood | 2 | 2 | 1 | 1 | 0.50 | false |
| false_denm | 2 | 2 | 2 | 1 | 0.50 | false |
| mixed | 2 | 2 | 2 | 1 | 0.55 | false |
| benign | 2 | 2 | 1 | 1 | 0.50 | false |

Important: the frozen Mixed policy requires one modality. Do not substitute a default requiring two modalities.

All baseline policies:

- Freshness window = 15 seconds.
- Minimum representative weight = 0.05.
- Opposition lambda = 1.

Network baseline:

- Base latency = 8 ms.
- Jitter = 3 ms.
- Configured PDR = 0.98.
- Max retries = 2.
- Retry backoff = 5 ms.
- Queue rate = 2,000,000 B/s.
- PBFT timeout = 120 ms.
- PBFT max views = 4.

Preserve original network semantics.

---

# 9. PHASE 3 — BASELINE EQUIVALENCE

Before implementing HRW-PS, validate the clean RSU8 implementation against the V5 primary_original_evidence profile.

Run matched pilot cells and compare:

- Case identities.
- Evidence identities and roots.
- Ground truth.
- QE results.
- Decisions.
- Trust-state transitions.
- Consensus outcomes.
- Ledger blocks.
- TP, TN, FP, FN.
- Method B metrics.
- Messages and bytes.
- Simulated E2E latency.

Use deterministic, reproducible conditions.

Known previous reference for density 20, seed 710001:

C100 and Distributed Original:

TP=7, FP=0, TN=79, FN=2.

Recall = 77.78%.

Decision Availability = 7/7.

C100 Messages per Case approximately 42.8843.

Distributed Messages per Case approximately 32.9504.

C100 P95 E2E approximately 14,157.01 ms.

Distributed P95 E2E approximately 14,116.23 ms.

Treat these as previous reference observations, not target values to force.

Verify the exact source configurations and provenance before comparing.

If discrepancies arise, identify their causes.

Never tune evidence weights or thresholds to force equivalence.

Document any deliberate corrections separately.

After successful equivalence validation:

- Commit the clean baseline.
- Record its exact SHA.
- Create a baseline-rsu8-original reference.
- Generate BASELINE_EQUIVALENCE_REPORT.md.

Do not proceed with the main campaign until the baseline gate passes.

---

# 10. PHASE 4 — IMPLEMENT HRW-PS

Final name:

HRW-Based Primary–Standby Evidence Coordination.

Primary scientific reference:

David G. Thaler and Chinya V. Ravishankar.

Using Name-Based Mappings to Increase Hit Rates.

IEEE/ACM Transactions on Networking, 1998.

DOI: 10.1109/90.663936.

https://doi.org/10.1109/90.663936

HRW is an existing algorithm. Do not claim it as a novel invention.

Our contribution is its integration into V-PUFT evidence coordination and evaluation.

## 10.1 Deterministic coordinator assignment

For each SubjectID, calculate:

Score_i = SHA256(CanonicalEncode(SubjectID, ValidatorID_i))

Rank the five validators by descending score.

Primary = Rank 1.

Standby = Rank 2.

Use deterministic validator-ID tie-breaking.

Use unambiguous canonical encoding.

Do not use attack labels, ground truth, future observations, local load, or global simulator knowledge to select the coordinator.

All RSUs must obtain the same ranking from identical inputs.

Select by SubjectID, not CaseID, so that window boundaries do not change the preferred coordinator for the same certificate.

Preserve CaseID for evidence grouping and evaluation.

If certificate identity is unavailable in existing traces, derive a documented deterministic simulated certificate identity independently of maliciousness labels.

Do not claim real pseudonym rotation was evaluated unless supported by the traces.

## 10.2 Normal operation

1. Source RSU observes an event.
2. Generate the original signed attestation.
3. Retain the attestation in a bounded local buffer.
4. Compute Primary and Standby using HRW.
5. Send the attestation to Primary only.
6. Deduplicate exact repetitions.
7. Apply original root aggregation, weighting, diversity and QE.
8. Distribute the required original validation bundle.
9. Perform original validator requalification.
10. Use existing PBFT-style consensus with QB=4/5.
11. Preserve original trust-state and ledger behavior.

The Standby must not perform parallel evidence collection or preliminary qualification during normal operation.

It remains a normal PBFT validator and participates in the original validation and consensus phases.

No coordinator-election messages.

No normal coordinator-announcement messages.

No routine backup evidence replication.

No signed-index protocol.

No periodic heartbeats unless a separately justified requirement is identified and approved.

## 10.3 Reactive recovery

Use bounded delivery and progress timeouts.

If a source cannot deliver evidence after the allowed retries, activate recovery through the predetermined Standby.

If delivery succeeded but expected progress is absent, use a bounded status-check mechanism.

An insufficient QE result is legitimate progress and must not automatically trigger recovery.

A missing REVOKED decision alone is not a failure signal.

The Standby retrieves available original evidence from sources when needed.

Do not reset:

- AttestationID.
- ObservationRootID.
- ObservedAt.
- Signature.
- Source identity.
- Evidence freshness.

Count every recovery message, failed attempt, acknowledgment, status query and response.

Do not expose internal simulator delivery truth to RSUs without modeling an actual transport feedback mechanism.

Use minimal message types. Prefer reusing existing transport semantics where technically valid.

Do not add a separate coordinator authority-transfer protocol.

## 10.4 Duplicate handling and competing execution

Primary and Standby are evidence collectors, not exclusive decision authorities.

Accept that temporary overlap can occur during delayed communication or false failure suspicion.

Within the simulator:

- Maintain one logical finalization context per canonical CaseID.
- Do not launch independent conflicting consensus sessions for the same case.
- Do not artificially merge evidence that was never communicated.
- Deduplicate recovered attestations.
- Prevent repeated final revocation.
- Preserve terminal REVOKED behavior.
- Preserve the original security decision rules.

Do not redesign production PBFT.

Do not present a simulator-level single-context mechanism as a proven distributed Byzantine locking protocol.

## 10.5 Security limitations

Explicitly document:

- Failure suspicion does not prove failure.
- Recovery depends on evidence availability, time, and sufficient quorum.
- A malicious coordinator may acknowledge and selectively hide evidence.
- HRW-PS does not guarantee detection of all deliberate omissions.
- Production Byzantine-safe view-change extensions are outside scope.
- Temporary duplicate work may occur during recovery.

Keep the solution simple.

---

# 11. PHASE 5 — TESTING AND RESOURCE PILOT

Implement comprehensive unit and integration tests covering:

- HRW determinism.
- Identical SubjectID and membership produce identical ranking.
- Primary and Standby are distinct authorized validators.
- Membership exclusions.
- Simultaneous observation.
- Same subject across case windows.
- Normal Standby inactivity as collector.
- Local evidence forwarding.
- Coordinator crash.
- ACK then stall.
- Transient delay.
- Primary return during recovery.
- Duplicate recovery triggers.
- Duplicate attestations.
- Correlated roots.
- Late and expired evidence.
- Preserved observation timestamps.
- Valid and invalid signatures.
- Insufficient evidence.
- Legitimate no-QE result.
- Competing submissions.
- Insufficient quorum.
- Terminal revocation.
- No repeated ledger revocation.
- Communication accounting.
- Archive and checkpoint validation.
- Resume without repeated cells.

Run all relevant historical tests as well.

Add a directed deliberate-omission test to demonstrate the known limitation without claiming protection that does not exist.

Test resource behavior at low, medium and high densities.

Measure actual wall time, memory and storage.

Determine the reference recovery timeout from measured delivery and confirmation latency and a justified margin.

Keep delivery timeout and progress timeout distinct unless a documented common scaling parameter is explicitly used.

Freeze the timeout before the main experiments.

Do not choose it by optimizing test-set Recall.

Generate:

- FINAL_HRW_PS_SPECIFICATION.md
- SAFETY_VALIDATION_REPORT.md
- RESOURCE_PROFILE.json
- RECOVERY_TIMEOUT_CALIBRATION.md

---

# 12. TRACE REUSE

Reuse existing C8 traces from the historical archive.

Expected:

- 5 densities.
- 10 seeds.
- 50 shared traces.

Validate:

- Trace SHA-256.
- Compressed and recovered content.
- Density.
- Seed.
- Layout.
- Detector compatibility.
- Attack generation settings.
- Ground-truth consistency.
- Evidence identity.
- Time ordering.

Do not use decision CSVs as a substitute for raw input traces.

Do not regenerate traces simply because the coordinator changes.

Do not run SUMO unless necessary after checking available archives.

If regeneration is unavoidable, document the exact missing or incompatible trace, preserve provenance, and ensure all compared architectures use the same replacement trace.

Do not modify historical raw files.

---

# 13. DATASET C — PRIMARY CAMPAIGN

Create an independent campaign:

results/final_rsu8_hrw_campaign/

Architecture A0:

Centralized C100, 8 RSUs.

Architecture A1:

Distributed Original, first_observer_then_hash, 8 RSUs, 5 validators, QB=4/5.

Architecture A2:

Distributed HRW-PS, 8 RSUs, 5 validators, QB=4/5.

All architectures must use identical compatible traces and the same frozen security configuration.

Primary matrix:

5 densities × 10 seeds × 3 architectures = 150 cells.

Normal fault profile.

Do not add theoretical DCEAP election messages to the original architecture.

Do not claim HRW reduces total communications compared with the original simulator before measuring it.

Use paired comparisons.

Where possible, preserve equivalent random transport opportunities through a documented reproducible random-number methodology. Do not silently introduce a different favorable random-loss sequence.

---

# 14. COORDINATOR FAULT CAMPAIGN

Architectures A1 and A2.

Densities: 20 and 100.

Four shared seeds, fixed before inspecting results.

Fault profiles:

1. Coordinator Crash.
2. ACK Then Stall.
3. Transient Delay.

2 architectures × 2 densities × 4 seeds × 3 profiles = 48 cells.

Use equivalent functional fault-injection rules.

Distinguish coordinator-function failure from complete validator-node failure.

Do not exceed f=1 and then interpret the result as a failure inside the assumed fault budget.

Include separate directed tests for complete validator failure.

Record whether recovery is triggered, whether evidence is recovered, whether QE is achieved, and whether the decision is finalized.

Record false recovery activations and duplicate work.

---

# 15. COMPLETE SENSITIVITY ANALYSIS — MANDATORY

Do not omit any of the following six factors.

Use One-Factor-at-a-Time methodology.

Keep every non-target parameter fixed at its reference value.

Reuse matching reference cells instead of unnecessarily repeating them.

Freeze the exact sensitivity manifest before reviewing final results.

## Factor A — Freshness

Reference: 15 seconds.

Alternatives: 12 and 30 seconds.

Do not change the 15-second case window.

Architectures: A0, A1, A2.

Densities: 20, 100.

Four shared seeds.

Additional cells: 48.

## Factor B — Required Sources

Position Offset only.

Reference: 2.

Alternatives: 1 and 3.

Do not change roots, zones, modalities, weights, or other policies.

Architectures: A0, A1, A2.

Densities: 20, 100.

Four shared seeds.

Additional cells: 48.

## Factor C — Packet Delivery Ratio

Reference: 0.98.

Alternatives: 0.95 and 1.00.

Keep delay, jitter, retries, and queue settings fixed.

Distinguish configured probability from observed delivery metrics.

Architectures: A0, A1, A2.

Densities: 20, 100.

Four shared seeds.

Additional cells: 48.

## Factor D — MARGIN THRESHOLD MATRIX

THIS FACTOR IS MANDATORY.

It was absent from the previous V5 sensitivity campaign.

Evaluate the complete attack-policy margin matrix.

| Attack | -0.10 | -0.05 | Baseline | +0.05 | +0.10 |
|---|---:|---:|---:|---:|---:|
| Position Offset | 0.35 | 0.40 | 0.45 | 0.50 | 0.55 |
| Speed Offset | 0.35 | 0.40 | 0.45 | 0.50 | 0.55 |
| Replay | 0.25 | 0.30 | 0.35 | 0.40 | 0.45 |
| Certificate Tamper | 0.15 | 0.20 | 0.25 | 0.30 | 0.35 |
| Flood | 0.40 | 0.45 | 0.50 | 0.55 | 0.60 |
| False DENM | 0.40 | 0.45 | 0.50 | 0.55 | 0.60 |
| Mixed | 0.45 | 0.50 | 0.55 | 0.60 | 0.65 |

Benign policy remains at 0.50.

Apply a common offset to all seven attack-policy thresholds for the primary matrix sensitivity study.

Use the inferred policy inside the security system, never the ground-truth attack label.

Evaluate all architectures, including the original distributed baseline.

Include Replay and Certificate Tamper.

Record qualification pathways:

- Crypto Only.
- Weighted Only.
- Both.
- Neither.

Verify the actual implementation of the cryptographic decisive threshold.

Architectures: A0, A1, A2.

Densities: 20, 100.

Four shared seeds.

4 shifts × 2 densities × 4 seeds × 3 architectures = 96 additional cells.

Report security trade-offs.

Do not automatically adopt thresholds that increase Recall.

Do not change frozen baseline thresholds.

## Factor E — Recovery Timeout

Architecture A2 only.

Reference timeout obtained from the resource and communication pilot.

Alternative scaling levels:

0.5 × reference.

2 × reference.

Keep retry semantics and unrelated parameters fixed.

Densities: 20, 100.

Four shared seeds.

Evaluate four profiles:

- Normal.
- Coordinator Crash.
- ACK Then Stall.
- Transient Delay.

Additional cells: 64.

Measure false recovery activation, successful recovery, added latency, communication cost, and decision availability.

## Factor F — Evidence Weights

This is confirmatory sensitivity, not new weight calibration.

Five factors:

C, rho, F, Q, eta.

For each factor, independently apply -20% and +20% relative perturbations.

For the selected weight:

alpha_i_new = alpha_i × (1 + delta).

For every other weight:

alpha_j_new = alpha_j × (1 - alpha_i_new) / (1 - alpha_i).

Verify:

- All weights are nonnegative.
- Sum of weights equals one within numerical tolerance.
- The selected weight receives the exact intended relative perturbation.
- Other weights are proportionally redistributed.
- Frozen baseline weights are unchanged.

Use full precision.

Do not use rounded values from charts as configuration input.

Architectures A0 and A2.

Densities 20 and 100.

Two shared seeds.

5 factors × 2 perturbations × 2 densities × 2 seeds × 2 architectures = 80 additional cells.

Preserve historical weight calibration results.

---

# 16. EXPECTED EXPERIMENT MANIFEST

| Stage | Cells |
|---|---:|
| Primary | 150 |
| Fault Evaluation | 48 |
| Freshness | 48 |
| Required Sources | 48 |
| PDR | 48 |
| Margin Threshold | 96 |
| Recovery Timeout | 64 |
| Evidence Weights | 80 |
| Total | 582 |

Sensitivity subtotal = 384.

This count excludes unit tests and directed resource pilots.

Do not label the campaign complete unless all 582 planned cells have valid outputs, or explicitly report incomplete or scientifically invalid cells and their reasons.

Do not silently reduce the campaign due to execution limits.

---

# 17. RESUMABLE CAMPAIGN RUNNER

Build one independent resumable runner.

Do not depend on conversation memory or manual continuation prompts.

Each cell must have a deterministic identity derived from:

- Campaign ID.
- Code commit.
- Architecture.
- Layout.
- Density.
- Seed.
- Fault profile.
- Sensitivity factor.
- Sensitivity level.
- Effective configuration hash.
- Trace hash.

Requirements:

- Atomic cell completion.
- Independent cell output directories.
- Output SHA-256 validation.
- Persistent manifest.
- Checkpoints.
- Completed-cell skipping.
- Failed-cell retry policy.
- Exclusive campaign lock.
- Stale-lock recovery with verified process identity.
- Child process per cell.
- Graceful shutdown.
- Explicit timeout.
- Resource preflight.
- Cross-platform RAM monitoring.
- Linux/cgroup-aware limits where applicable.
- Disk-space reserve.
- Logging of every attempt.
- No duplicate active execution.
- No reuse of outputs produced by incompatible commits/configurations.
- Resume after process or environment interruption.
- Do not corrupt completed outputs when a cell fails.

Start with one worker.

Increase parallelism only after measuring CPU, RAM, storage, and throughput safely.

Do not bypass memory or disk checks to force progress.

Use approved resource budgets.

If the current environment has a six-hour task limit, divide execution into resumable bounded tasks rather than concealing the limit.

Persist outputs outside ephemeral task storage before task termination.

Provide actual verified commands for:

- initialize
- validate
- dry-run
- status
- run
- resume
- verify
- analyze
- report

---

# 18. DURABLE PROJECT STATUS FOR CODEX AND DOT

Maintain:

docs/final_research/MASTER_PLAN.md

docs/final_research/EXECUTION_PROGRESS_AR.md

results/final_rsu8_hrw_campaign/CAMPAIGN_SPEC.json

results/final_rsu8_hrw_campaign/TRACE_MANIFEST.json

results/final_rsu8_hrw_campaign/EFFECTIVE_CONFIGS.json

results/final_rsu8_hrw_campaign/RUN_CONTEXT.json

results/final_rsu8_hrw_campaign/RUN_STATUS.json

results/final_rsu8_hrw_campaign/RUN_MANIFEST.csv

results/final_rsu8_hrw_campaign/ERROR_LOG.jsonl

results/final_rsu8_hrw_campaign/RESOURCE_PROFILE.json

Create a concise machine-readable status containing:

- Campaign ID.
- Current commit.
- Current phase.
- Current environment identifier.
- Active runner identity.
- Active cell.
- Expected cells.
- Completed and verified cells.
- Failed cells.
- Pending cells.
- Status by sensitivity factor.
- Last progress timestamp.
- Resource state.
- Active blocker.
- Retry count.
- Exact safe resume command.
- Durable output location.
- Next required action.

Publish status regularly to a location accessible to authorized monitoring tasks.

Do not publish secrets, private credentials, or machine-specific access tokens.

When GitHub is used for progress synchronization, commit only necessary compact status and reproducible scientific summaries.

Store large traces and outputs in approved durable storage, not indiscriminately in Git.

---

# 19. EXECUTION ENVIRONMENT

Determine whether Codex Cloud, the authorized local computer, or an approved persistent Linux machine has the required:

- Raw traces.
- Repository access.
- Python dependencies.
- RAM.
- CPU.
- Storage.
- Durable checkpoint storage.
- Execution permissions.

Prefer a persistent environment for the long campaign if cloud task limits prevent uninterrupted execution.

Do not assume access to external servers.

Do not provision paid resources without authorization.

Do not assume that a new cloud task can access files created by a previous isolated task.

Implement a verified handoff mechanism using the approved durable storage location.

If the local computer is offline and required traces exist only there, continue independent development and tests, then report the trace access blocker.

---

# 20. REQUIRED SCIENTIFIC METRICS

Security:

- TP, TN, FP, FN.
- Precision.
- Recall — Method B.
- FRR using the original definition.
- F1-score.
- MCC.
- Fixed Opportunity Detection.
- Fixed Opportunity Protection.

Performance:

- P95 End-to-End Latency.
- PDR.
- Messages per Case.
- Communication Bytes per Case.
- Decision Availability.

Consensus and ledger:

- Consensus Overhead Ratio.
- Ledger Overhead Ratio.
- P95 Ledger Consistency Delay.

Coordinator:

- Coordinator Election Messages.
- Coordinator Announcement Messages.
- Coordinator Control Messages.
- Evidence Forwarding Messages.
- Recovery Messages.
- Acknowledgments.
- Status Queries.
- Recovery Success Rate.
- Recovery Latency.
- Evidence Delivery Rate.
- Duplicate Arrival Rate.
- Duplicate Processing Rate.
- Coordinator Load Distribution.
- False Recovery Activation Rate.

CPU and Peak Memory remain diagnostic metrics only.

Do not use them as primary scientific acceptance gates.

Preserve the exact original definitions of all historical metrics.

Explicitly distinguish new communication metrics and their denominators.

Decision Availability:

Committed malicious revocations / Initially QE-qualified malicious nonterminal cases.

Report pre-QE failures separately.

Do not allow reduced QE eligibility to create misleading Decision Availability improvements.

Undefined denominators must be handled explicitly and consistently.

---

# 21. STATISTICAL ANALYSIS

Analyze all completed valid cells.

Pair comparisons by:

Density, Seed, Trace Hash.

Compare:

A0 versus A2.

A1 versus A2.

Provide:

- Results per density.
- Results per architecture.
- Results per attack.
- Confusion matrices.
- Paired differences.
- Confidence intervals.
- Seed-level variability.
- Communication breakdown.
- Failure and recovery analysis.
- Sensitivity analysis for all six factors.

Distinguish pooled metrics from averages of seed-level metrics.

Distinguish pooled P95 from the mean of per-seed P95 values.

Use an appropriate paired statistical methodology and state its limitations.

Do not claim statistical significance without supporting analysis.

Do not claim equivalence from failure to reject a difference.

Do not make unsupported claims of security superiority or architectural efficiency.

---

# 22. FINAL DELIVERABLES

Produce:

BASELINE_IDENTIFICATION.md

ARCHIVE_VERIFICATION_REPORT.md

BUGFIX_PORTING_REGISTER.csv

RSU8_INVARIANTS_REPORT.md

BASELINE_EQUIVALENCE_REPORT.md

FINAL_HRW_PS_SPECIFICATION.md

EXPERIMENT_PLAN.md

SENSITIVITY_PLAN.md

SAFETY_VALIDATION_REPORT.md

EXECUTION_PROGRESS_AR.md

FINAL_METRICS_BY_SEED.csv

FINAL_ARCHITECTURE_SUMMARY.csv

FINAL_ATTACK_SUMMARY.csv

FINAL_CONFUSION_MATRICES.csv

FINAL_COMMUNICATION_BREAKDOWN.csv

FINAL_COORDINATOR_RECOVERY.csv

FINAL_DECISION_AVAILABILITY.csv

FINAL_SENSITIVITY_SUMMARY.csv

FINAL_PAIRED_COMPARISONS.csv

FINAL_PROVENANCE_MANIFEST.json

FINAL_VALIDATION_REPORT.json

Also produce:

VPUFT_Final_Research_Report.html

VPUFT_Final_Methodology_AR.md

VPUFT_Final_Methodology_EN.md

VPUFT_Final_Chapter5_AR.docx

VPUFT_Final_Chapter5_AR.pdf

VPUFT_Final_Seminar.pptx

COMMITTEE_RESPONSE_MATRIX.md

CLAIMS_AND_LIMITATIONS.md

The HTML report must be self-contained, with clear navigation, tables, diagrams, charts, and reproducible source references.

Provide the final thesis results in four logical categories:

1. Security.
2. Communication and performance.
3. Consensus and ledger.
4. Coordinator recovery and availability.

Include detailed Margin Threshold Sensitivity tables and charts.

Do not omit unfavorable results.

If the original seminar template is available, preserve its design when producing the final presentation.

---

# 23. FINAL VALIDATION

Before marking the project complete, verify:

- Dataset B remains unchanged.
- Historical artifacts are recoverable.
- Clean RSU8 baseline equivalence was validated.
- C8 is used throughout Dataset C.
- Validators = 5.
- QB = 4.
- Sensing-only validators = 0.
- Sensing-only writable replicas = 0.
- Frozen baseline weights and policies match exactly.
- HRW ranking is deterministic.
- Standby is inactive as collector during normal operation.
- Election messages = 0.
- Normal coordinator announcements = 0.
- Recovery messages are accounted for.
- No duplicated evidence contribution.
- No duplicated final revocation.
- Method B remains correct.
- All six sensitivity factors were evaluated.
- Margin Threshold has 96 valid planned cells.
- Total experiment manifest contains 582 planned cells.
- Every result is traceable to code, configuration, seed, and trace hashes.
- All reports agree with actual CSV results.
- No fabricated or estimated values are presented as measured results.

Create a final completion audit with PASS, FAIL, or BLOCKED for every requirement.

---

# 24. AUTONOMOUS EXECUTION POLICY

Follow the phases in order.

When one phase passes its gate, continue to the next without waiting for routine user instructions.

If a phase is temporarily blocked, complete other independent tasks where scientifically valid.

Persist progress before every interruption.

Never repeat verified completed cells.

Do not expand the architecture into new consensus or evidence-availability research.

Do not optimize parameters after observing results unless explicitly authorized as a separate study.

Do not modify main or merge the final branch automatically.

Commit validated milestones to the approved research branch.

Keep the final research branch reproducible and clean.

If completion requires additional tasks, prepare the exact handoff specification and verified resume command.

The definition of DONE is not “HRW implemented.”

DONE means implementation, verification, the complete planned experimental campaign, all six sensitivity analyses, scientific validation, reproducible results, and final deliverables.

Start with Phase 0 now, then proceed through the full approved research workflow.

---

# Approved final closure amendment — 13 December 2026

The original 582-cell Dataset C and the 16-cell recovery diagnostic remain immutable historical datasets. The recovery callback correction and event-level instrumentation were validated separately. HRW-PS remains the proposed final architecture; A0 and A1 remain comparison references.

The approved final communication change is limited to a source-visible progress indication in an existing evidence ACK. An ACK continues to confirm receipt. A source suppresses its scheduled status query only after receiving an ACK that also reports actual coordinator progress. The crash, ACK-then-stall, transient-delay, lost-ACK, and legitimate no-QE paths retain bounded recovery checks. No scientific security parameter, C8 infrastructure setting, trace, or consensus rule changes.

The final A2 campaign is separate and contains exactly 258 cells: primary 50, coordinator faults 24, freshness 16, required sources 16, PDR 16, margin thresholds 32, recovery timeout 64, and evidence weights 40. The first eight density-20/100 pilot cells belong to the 258. Expansion requires matched security decisions against the corrected diagnostic, reduced normal status traffic without increased false recovery, and an independent full-trace instrumentation-on/off equivalence control. The runner uses one child at a time, a 2 GiB available-RAM minimum, a 20 GB free-disk reserve, atomic hashed cell output, and resumable checkpoints.

After 258 verified A2 cells, construct a separate final 582-position result manifest from 170 preserved A0 results, 154 preserved A1 results, and 258 new A2 results. Every row must identify its source dataset, code commit, trace hash, effective configuration hash, and output hashes. Recalculate the approved metrics and all six sensitivity factors, including the complete 96-cell composite margin analysis. Report unavailable historical event-level metrics as unavailable. Update scientific reports, chapter, seminar, completion audit, provenance, progress and README. Only after validation, commit and push the approved research branch to GitHub, verify matching local and remote heads, and do not merge or force-push. Preserve large raw outputs locally with hashes and a documented backup location. The practical phase closes only after these gates pass or remaining blockers are explicitly recorded.
