# HRW-Based Primary–Standby Evidence Coordination

Status: Phase 3 matched baseline gate passed. Deterministic ranking and the
normal A2 forwarding path are implemented and tested. Reactive recovery,
fault injection, timeout calibration, and campaign execution remain pending.
This document records the protocol contract for implementation and validation.

## Scientific scope

HRW is the existing name-based mapping algorithm described by David G. Thaler
and Chinya V. Ravishankar, “Using Name-Based Mappings to Increase Hit Rates,”
IEEE/ACM Transactions on Networking, 1998, DOI: 10.1109/90.663936. The study
evaluates its use for V-PUFT evidence coordination. It does not claim to invent
HRW or change PBFT.

The fixed system has C8's eight RSUs, five validators (`rsu-1` through
`rsu-5`), three sensing-only RSUs (`rsu-6` through `rsu-8`), fault budget one,
and PBFT quorum four. Every evidence, trust, and consensus rule is loaded from
the frozen Dataset B effective configuration except the approved RSU8
membership change.

## Subject mapping

The archived trace provides a stable simulated pseudonym for a vehicle. It
does not provide certificate serial numbers or pseudonym-rotation events. The
subject is therefore `simulated-certificate:` followed by the existing
pseudonym. This identity is independent of case window, attack label, ground
truth, and future observations. No real certificate rotation is evaluated.

For each authorized validator, encode the UTF-8 subject and validator IDs with
separate four-byte big-endian lengths after the domain prefix
`VPUFT-HRW-PS-v1\0`. The score is SHA-256 of those bytes. Rank scores in
descending order, breaking a hypothetical hash tie by validator ID in
ascending order. Rank 1 is Primary; Rank 2 is Standby. The implementation in
`src/vpuft/hrw_assignment.py` is pure and has no simulator state.

## Normal path

The source keeps the original signed attestation in a bounded local buffer,
and forwards it to Primary only. Local evidence is accepted without a network
hop when Primary is the source. Exact repetitions are deduplicated. Primary
applies the original evidence weighting, root correlation suppression,
supporting/opposing evidence, diversity gate, and QE. On QE, it sends the
original validation bundle to the other four validators, which independently
requalify. Existing PBFT with quorum four performs finalization; the existing
trust state and ledger behavior follow. Standby remains a PBFT validator but
does not collect or prequalify evidence in this path. The path sends zero
coordinator-election messages and zero routine coordinator announcements.

An insufficient QE result is legitimate progress. The absence of a REVOKED
decision alone is not a recovery signal.

## Reactive recovery

A source activates the predetermined Standby after bounded evidence-delivery
failure. If a delivery acknowledgment exists but expected progress has not
arrived, it first uses a bounded status query and response. Transport feedback
must arise from an actual modeled acknowledgment or timeout; simulator
internal delivery truth must not be passed to an RSU as privileged knowledge.
Standby requests available original attestations from sources and deduplicates
them by AttestationID. It retains their signatures, ObservationRootIDs,
ObservedAt values, source IDs, and evidence freshness. Every attempt,
acknowledgment, query, response, and recovery message is counted, including
failed attempts. Delivery and progress timeouts are distinct, calibrated from
the resource pilot, frozen before Dataset C, and never tuned to Recall.

Within this simulator, one canonical CaseID has one logical finalization
context. A late Primary and active Standby may overlap, but they must not
launch conflicting independent consensus sessions or cause repeated terminal
revocation. Evidence must never be merged into a collector unless it was
actually communicated to that collector. This simulator context is not a
distributed Byzantine lock or a production PBFT view-change proof.

## Known limits

Failure suspicion does not prove a fault. Recovery depends on surviving local
evidence, remaining freshness time, and quorum. A malicious Primary may
acknowledge evidence and selectively hide it; HRW-PS does not guarantee
detection of every deliberate omission. Temporary duplicate work may occur.
Production Byzantine-safe view-change and evidence-availability guarantees
are outside this study.

## Validation gate

No Dataset C cell may run until the HRW normal and fault tests pass, the timeout
is frozen, and the resource gate passes. Four A0/A1 matched baseline pilots
pass the V5 comparison. The present A2 implementation has only the normal
forwarding path; no HRW Dataset C outcome is yet measured.
