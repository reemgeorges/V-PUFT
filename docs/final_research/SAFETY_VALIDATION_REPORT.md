# HRW-PS safety validation checkpoint

Status: **PARTIAL**. This report does not authorize Dataset C execution.

The four matched A0/A1 C8 baseline pilots at densities 20 and 100 passed the
read-only V5 comparisons; the baseline tag is `baseline-rsu8-original` at
`10cd3118fff5ff4f1a9dfdf881b3a02e54b68cc4`. The current lightweight
suite passed 100 tests, with one slow live pilot deselected. Directed tests
cover deterministic HRW ranking, fixed validator membership, normal standby
inactivity, recovery on crash, ACK then stall, and transient delay, preserved
observation times, deliberate omission, no-QE progress, bounded buffering,
single finalization, and 4/5 quorum. Two offline validators yield no commit;
that test is outside the f=1 assumption.

The corrected density-20 A2 pilot with proposed timeouts had zero recovery
activations and TP=7, FP=0, TN=79, FN=2. Three scoped rsu-1 coordinator
fault pilots each activated recovery for 29 cases and had TP=6, FP=0, TN=83,
FN=3. Crash recovered 484 attestations; ACK then stall and transient delay
recovered 570 each. These pilots are diagnostic only. They are excluded from
the 582-cell manifest and from all final scientific claims. The prior
`hrw_A2_recovery_d20_s710001` pilot is invalid due to cross-case callback
binding and is preserved for audit. The corrected output is in its `_v2`
directory.

An A1 fault wrapper now injects the same named coordinator-function faults
into a fixed validator identity while retaining the original A1 protocol for
normal cells. In the density-20 ACK-stall pilot, 25 A1 cases targeted that
coordinator, each producing an explicit pre-QE failure; 76 modeled fault ACK
attempts were recorded. This pilot is also excluded from Dataset C. The
normal A1 implementation was not replaced. The complete lightweight suite
passed 103 tests with one slow live pilot deselected.

A2 normal resource pilots at densities 20, 60, and 100 with the proposed
timeouts had zero recovery activations. Their Method B confusion counts were,
respectively, (TP, FP, TN, FN) = (7, 0, 79, 2), (20, 0, 237, 6), and
(30, 0, 393, 14). These values are retained as diagnostic observations.

Remaining gates: a full campaign runner with per-cell resource gates and
verified resume, additional peak-memory diagnostics, and all 582 valid
cells. The directed
omission test confirms that ACK and status progress cannot prove that the
collector submitted all evidence. This mechanism is not a Byzantine-safe
view-change or evidence-availability guarantee.

## Final campaign update (12 December 2026)

The remaining runner and resource gates were implemented and used. All 582
Dataset C cells completed with independently verified SHA-256 outputs, including
all 96 margin cells. The current non-slow historical and HRW-PS test suite
passed **105 tests**, with one slow live pilot deselected. Postprocessing
recomputed Method B confusion counts and message/byte totals in every cell,
and evaluated fixed opportunities from all 50 shared raw C8 traces.

The final audit records two unavailable measurements: the saved outputs do not
associate every recovery activation with a result and latency, and do not
record every arrival before deduplication. Exact per-activation recovery
success/latency and duplicate arrival/processing rates therefore cannot be
reported from this immutable campaign. See `FINAL_COMPLETION_AUDIT.json`.
