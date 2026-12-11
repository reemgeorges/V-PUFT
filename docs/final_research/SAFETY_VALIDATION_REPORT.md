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

Remaining gates: equivalent A1 fault injection, resource tests at low,
medium, and high density, frozen timeout, a full campaign runner with per-cell
resource gates and verified resume, and all 582 valid cells. The directed
omission test confirms that ACK and status progress cannot prove that the
collector submitted all evidence. This mechanism is not a Byzantine-safe
view-change or evidence-availability guarantee.
