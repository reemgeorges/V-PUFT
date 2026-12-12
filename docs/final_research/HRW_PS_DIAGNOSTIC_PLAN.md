# HRW-PS recovery correctness diagnostic v2

**Frozen reference:** `3066e2d5822f94595aa7a7617a3e8bd2e0b645e1`; Dataset C remains 582/582 verified and immutable. The previously saved [root-cause analysis](HRW_PS_ROOT_CAUSE_ANALYSIS.md) is preserved. This diagnostic uses `results/hrw_ps_recovery_diagnostic_v2/`, a distinct campaign identity, new code commit, and per-cell hashes.

## Approved 16-cell matrix and comparison

| Dimension | Frozen selection |
|---|---|
| Architectures | A1 Distributed Original; A2 HRW-PS |
| Densities | 20, 100 |
| Shared seed | 710001, predeclared |
| Fault profiles | normal, coordinator_crash, ack_then_stall, transient_delay |
| Total | 2 × 2 × 1 × 4 = **16 cells** |

Every cell references the matching frozen Dataset C cell. The diagnostic runner checks that its C8 trace hash and **full effective scientific configuration hash** match the reference. The original outputs are comparison references only; they are never run or overwritten. The worker is one child process per cell. The original 2 GiB available-RAM and 20 GB free-disk gates run before every cell; completion is atomic and SHA-256 validated. The manifest supports restart without repeating a verified cell. A single separate diagnostic lock prevents duplicate execution.

The repair changes only the captured recovery callback used for a delivered source response. It binds the callback together with its source buffer. There is no change to HRW assignment, evidence weights, QE, diversity, freshness, case windows, consensus, state transitions, or transport parameters. Normal-path ACK and status behavior is retained for this comparison. A directed three-source regression asserts 2+15+15 delivered attestations reach case processing with their original identities, signatures, roots and observation times. Four deterministic normal/fault tests compare instrumentation enabled and disabled and require identical decisions, messages, consensus, ledger blocks and evidence rows. These are tests, not experimental cells.

## Event schema and denominators

Only A2 diagnostic cells write `diagnostic_events.json`. Each event has `case_id`, simulated subject ID, event type and simulated time. Identity events include `attestation_id`, root ID, source, original observed time and a signature hash; the cryptographic signature itself is not rewritten. Recovery events link `activation_id`, trigger, primary, standby, per-source request/response IDs, pre-dedup collector arrivals, processing acceptance or rejection, qualification reason, and case outcome. `evidence_eligibility` records validity and expiry at the original qualification time. Instrumentation is append-only and sends no simulated messages.

Report separately:

- Collection completion: an activation with `recovery_collection_complete`. Collection success additionally requires no recorded request/response failure and exact equality of the source-specific requested and returned attestation-ID multisets. Standby-local evidence is counted separately as accepted, without a network request.
- QE evaluation and qualification after activation, distinct from collection success.
- Committed revocation after activation, distinct from legitimate no-QE progress.
- Collection latency: completion time minus activation time. Outcome latency: linked decision or qualification time minus activation time. Undefined endpoints remain `NA`.
- Duplicate arrival: repeated `(case_id, attestation_id)` among recorded collector arrivals, including arrivals at different collectors. Denominator is all recorded collector arrivals. Duplicate processing: rejected duplicate-ID attempts among `recovery_evidence_processing` attempts; report case processing separately.
- Evidence requested and returned by ID, accepted at recovery deduplication, rejected as duplicate or delivery failure, and expired at QE. A requested ID absent from a delivered response is not called a duplicate.

These diagnostic definitions are explicit and do not retrofit the two blocked audit metrics into frozen Dataset C. The 16 cells diagnose a mechanism at one seed; they cannot establish population-level corrected effects or statistical significance. Any broader replication needs separate approval.

## Commands

Run from repository root using the approved venv:

```powershell
$py = 'C:\Users\reemg\OneDrive\Desktop\master\6\v10\.venv\Scripts\python.exe'
& $py scripts/run_hrw_recovery_diagnostic.py initialize
& $py scripts/run_hrw_recovery_diagnostic.py validate
& $py scripts/run_hrw_recovery_diagnostic.py run
& $py scripts/run_hrw_recovery_diagnostic.py resume
& $py scripts/run_hrw_recovery_diagnostic.py verify
```

`run` and `resume` both skip verified cells. `--max-cells N` permits bounded sessions. Never invoke the frozen Dataset C runner for this follow-up.
