# Scenario 5 8-RSU Architecture and Topology Audit

## Frozen placement

The table is copied from training-only candidate in commit 387b86c26107e69758ce5007ee700814aef65598, results/rsu8_pilot/placement_preregistered.json. Coordinates are not retuned.

| RSU | x | y | Domain | Reliability | New role |
|---|---:|---:|---|---:|---|
| rsu-1 | 0 | 145 | domain-1 | 0.960 | sensing + validator |
| rsu-2 | 145 | 0 | domain-1 | 0.948 | sensing + validator |
| rsu-3 | 0 | -145 | domain-2 | 0.936 | sensing + validator |
| rsu-4 | -145 | 0 | domain-2 | 0.924 | sensing + validator |
| rsu-5 | -150 | 500 | domain-3 | 0.912 | sensing |
| rsu-6 | 200 | -500 | domain-3 | 0.900 | sensing |
| rsu-7 | -500 | 150 | domain-3 | 0.900 | sensing-only |
| rsu-8 | 500 | -150 | domain-3 | 0.900 | sensing-only |

Reliability/domain attributes are inherited, not newly assigned. The topology has only three domain labels; RSU-5..8 share domain-3. This is not proof of independent operators or tolerance to correlated domain compromise.

Sensor range remains 450 m; geographic cells remain unchanged. Repeated reports of the same CAM keep the original observation_root_id. Extra reports do not create independent roots.

## Validator, ledger and witness roles

- Voters RSU-1..4, f=1, q=3/4. This is V4, not V5.
- Keep simulation.rsu_count=6 in C6/C8 to fix architecture/ledger-node construction. Sensor input has six or eight positions. A test must prove RSU-7/8 do not enter ledger or vote membership.
- Witness routing is held to RSU-1..6 through an experiment-only adapter. No production source/default changes.
- Existing loader separates sensor-file locations from architecture node count. The harness must prove RSU-7/8 can generate genuine observation sources without becoming validators/ledger nodes; if not, stop.

## Architecture assumptions

Centralized C100: existing 100 ms backhaul and central availability 0.995. Distributed: four-validator PBFT-style model, f=1, quorum 3. C0 is not run.

Central service availability is per-case Bernoulli behavior; Distributed uses simulated transport/PBFT. These are not equivalent failure models and do not prove deployment uptime or BFT. Centralized 1.000 ms ledger delay is a fixed model offset; C100 omits PBFT replication/quorum cost.

## Interpretation constraints

State-aware Method B excludes already-terminal windows from confusion counts and reports them separately. Fixed opportunity detection needs actual observation plus committed revocation; protection counts emissions strictly after first committed revocation. Do not conflate coverage, detection, protection or denominator changes.

The prior 8-RSU pilot improved detection but failed resource gates; its NO-GO remains. Do not claim full Byzantine tolerance, evidence completeness, malicious-coordinator recovery or cross-view PBFT safety.
