# Claims and limitations

Across the 50 paired primary traces, A1 and A2 produced identical pooled Method B confusion counts (TP=975, FP=0, TN=11813, FN=286). A2 averaged 45.48 attempted messages per case versus 30.02 for A1; mean bytes per case were 33,772.78 versus 28,014.41. These results do not support a normal-traffic communication reduction claim for HRW-PS.

In the directed fault matrix, A2 had lower mean seed Method B recall than A1 under each of the three tested coordinator fault profiles. Decision Availability stayed 1.0 for initially QE-qualified malicious nonterminal cases, while pre-QE failures remained separate. The reported fault profiles affect coordinator function under the specified f=1 budget; this is a simulator result, not a proof of production Byzantine recovery.

## Supported claims

- All 582 frozen cells, including all 96 margin cells, have independently verified output hashes.
- A1 and A2 had equal pooled primary Method B confusion counts and fixed-opportunity rates on the paired traces.
- A2 incurred greater normal-operation attempted message and byte cost in these runs.
- The fault experiment showed recovery activity and pre-QE losses; the result is not a guarantee of fault tolerance.

## Limitations

- HRW is an existing ranking algorithm; the contribution is its integration and measurement in V-PUFT.
- Failure suspicion is not proof of failure. A malicious primary can acknowledge then selectively hide evidence; HRW-PS does not guarantee detection of all deliberate omissions.
- The simulator uses one finalization context per canonical case. This is not a distributed Byzantine locking or production PBFT view-change proof.
- Temporary duplicate work can occur during recovery. Recovery needs source evidence, time, and a sufficient validator quorum.
- Subject IDs are stable simulated certificate identities derived from traces. Real pseudonym rotation was not evaluated.
- The primary comparison covers one C8 Scenario 5 layout, the frozen detector and evidence settings, five validators, f=1, and QB=4/5. Generalization beyond these settings is untested.
- Paired bootstrap intervals use only ten seeds per density. Overlap or a zero-spanning interval is not evidence of equivalence.
- Messages and bytes count attempted transport transmissions including drops/retries. CPU and memory are diagnostic only. Undefined denominators remain undefined.
- The frozen outputs do not identify every recovery activation's result and latency or every pre-dedup evidence arrival; exact recovery success/latency and duplicate arrival/processing rates remain unmeasured.
