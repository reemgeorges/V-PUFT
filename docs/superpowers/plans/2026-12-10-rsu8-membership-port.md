# RSU8 Membership and Consensus Port Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the approved five-validator, 4/5 quorum and sensing-only separation to the frozen scientific baseline without changing evidence rules.

**Architecture:** Extend PBFT configuration with explicit quorum and a canonical membership digest, bind votes and proposals to that digest, and select writable replicas from validators while excluding declared sensing-only RSUs. Keep the original coordinator and evidence protocol unchanged.

**Tech Stack:** Python 3.10+, pytest, existing `vpuft` simulator.

**Spec:** `docs/final_research/MASTER_PLAN.md` sections 1–8 and 23.

## Global Constraints

- C8 has eight RSUs; validators are `rsu-1` through `rsu-5`; sensing-only are `rsu-6` through `rsu-8`.
- `f=1`, explicit quorum `q=4`; frozen Dataset B weights, policies, detector, and network settings remain unchanged.
- Do not import evidence announcements, receipt dissemination, coordinator terms, or other abandoned paths.
- Historical four-validator configurations must still resolve to `q=3` and pass existing tests.

## Review Focus

- A five-validator `q=3` configuration must fail Byzantine certificate-intersection validation.
- Duplicate or noncanonical validator names must not silently create multiple identities.
- A sensing-only RSU must never be a validator or writable replica.
- The same vote under a different membership or epoch must have a different signed payload.
- Existing four-validator execution must retain its prior quorum and behavior.

---

### Task 1: Explicit quorum and sensing-only configuration

**Files:**
- Modify: `src/vpuft/config.py`
- Modify: `src/vpuft/architectures/distributed_extension.py`
- Test: `tests/test_rsu8_membership_port.py`

**Interfaces:**
- Produces: `PBFTConfig.resolved_quorum: int`, `PBFTConfig.membership_digest: str`, `PBFTConfig.validate() -> None`, and `replica_membership(validators: tuple[str, ...], rsu_count: int, sensing_only_rsu_ids: tuple[str, ...] = ()) -> tuple[str, ...]`.
- Consumes: frozen `load_config()` and existing `ResearchConfig.validate()`.

- [ ] **Step 1: Write failing tests** for five validators with `q=4`, rejection of `q=3`, canonical identity rejection, and exactly five replicas when RSU-6/7/8 are sensing-only.
- [ ] **Step 2: Run** `python -m pytest -q -o addopts='' tests/test_rsu8_membership_port.py`; expected failure is missing explicit quorum and replica membership behavior.
- [ ] **Step 3: Implement** the interfaces above and parse `quorum_size`, `membership_epoch`, and `sensing_only_rsu_ids` in `load_config`; apply `replica_membership` to the distributed run's ledger construction. Preserve all existing evidence fields and defaults.
- [ ] **Step 4: Run** `python -m pytest -q -o addopts='' tests/test_rsu8_membership_port.py tests/test_consensus.py`; expected all pass.
- [ ] **Step 5: Commit** this tested configuration and replica port with its register rows.

### Task 2: Membership-bound PBFT signatures

**Files:**
- Modify: `src/vpuft/consensus.py`
- Test: `tests/test_rsu8_membership_port.py`

**Interfaces:**
- Consumes: `PBFTConfig.membership_digest` and `PBFTConfig.resolved_quorum` from Task 1.
- Produces: `consensus_vote_payload(config: PBFTConfig, *, case_id: str, view: int, phase: str, digest: str) -> dict[str, str | int]`.

- [ ] **Step 1: Write failing tests** asserting the signed payload changes with validator membership or epoch, and a five-validator consensus run requires four commit votes.
- [ ] **Step 2: Run** the new tests; expected failure is missing membership binding or a 3-vote commit.
- [ ] **Step 3: Implement** membership digest in signed proposal and vote payloads and use `resolved_quorum` for both synchronous and asynchronous finalization.
- [ ] **Step 4: Run** `python -m pytest -q -o addopts='' tests/test_rsu8_membership_port.py tests/test_consensus.py tests/test_architecture_transport_fairness.py`; expected all pass.
- [ ] **Step 5: Commit** this tested consensus port with its register row.
