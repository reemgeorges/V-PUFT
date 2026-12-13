# Claims and limitations

Across the 50 paired primary traces, the final corrected A2 and preserved A1 produced Method B counts TP=975, FP=0, TN=11813, FN=286. A2 averaged 39.84 attempted messages and 33,231.32 bytes per case, versus 30.02 messages and 28,014.41 bytes for A1. The bounded progress-ACK change reduced A2 status traffic, but A2 retains greater normal communication cost than A1.

In the directed coordinator-function fault matrix, mean seed Method B recall was A2 73.58% versus A1 73.21% under crash; A2 73.58% versus A1 73.21% under ACK-then-stall; and A2 73.58% versus A1 74.97% under transient delay. These descriptive differences depend on the fixed fault target and four paired seeds per density. Pre-QE failures are separate from conditional Decision Availability. The simulator result is not a production Byzantine recovery proof.

## Supported claims

- The final composite has 582 traced result positions: 324 preserved A0/A1 and 258 corrected A2, including all 96 margin cells.
- A1 and corrected A2 had equal pooled primary Method B confusion counts and fixed-opportunity rates on the paired traces.
- The progress-ACK reduced A2 status queries and attempted messages versus frozen A2, while A2 still exceeded A1's normal attempted message and byte cost.
- Corrected A2 recovery was measured per activation; pre-QE losses and conditional Decision Availability are reported separately.

## Limitations

- HRW is an existing ranking algorithm; the contribution is its integration and measurement in V-PUFT.
- Failure suspicion is not proof of failure. A malicious primary can acknowledge then selectively hide evidence; HRW-PS does not guarantee detection of all deliberate omissions.
- The simulator uses one finalization context per canonical case. This is not a distributed Byzantine locking or production PBFT view-change proof.
- Temporary duplicate work can occur during recovery. Recovery needs source evidence, time, and a sufficient validator quorum.
- Subject IDs are stable simulated certificate identities derived from traces. Real pseudonym rotation was not evaluated.
- The primary comparison covers one C8 Scenario 5 layout, the frozen detector and evidence settings, five validators, f=1, and QB=4/5. Generalization beyond these settings is untested.
- Paired bootstrap intervals use only ten seeds per density. Overlap or a zero-spanning interval is not evidence of equivalence.
- Messages and bytes count attempted transport transmissions including drops/retries. CPU and memory are diagnostic only. Undefined denominators remain undefined.
- The corrected A2 outputs record activation-level recovery and pre-dedup evidence events. Historical A0/A1 outputs lack this event-level instrumentation; their corresponding rates are unavailable rather than zero.
- Three normal-profile false activations occurred after a case had already finalized; their raw event records put the prior finalization before activation. Outcome latency is undefined for those activations and excluded from the reported mean, without altering raw records or recovery counts.
- A delivered progress ACK can suppress a redundant status check, but loss of that ACK can still cause bounded false suspicion. A malicious primary may lie about progress or selectively omit evidence.
