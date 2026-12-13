# HRW-PS final closure: frozen implementation and execution gate

The final proposed architecture remains HRW-PS. A0 and A1 are reference architectures. Dataset B, the original 582 Dataset C cells, and the 16 corrected diagnostic cells are immutable references.

## Minimal source-visible communication change

The existing 96-byte evidence ACK still confirms receipt. After the primary has evaluated a case, the ACK type `HRW_EVIDENCE_ACK_PROGRESS` also carries one progress bit. The source suppresses its scheduled status query only after **that ACK is delivered to the source**. When the primary has not progressed, it sends the ordinary `HRW_EVIDENCE_ACK`, preserving the bounded status query and standby recovery path. A crash yields no ACK and retains the delivery timeout. The response-binding repair from the corrected diagnostic remains active. No election, announcement, periodic heartbeat, routine standby evidence collection, replica protocol, or consensus redesign is introduced.

The primary sets the bit from its own local progress before transmission. The source never reads the simulator's coordinator context to decide whether to query. The ACK uses the same size and keyed transport opportunity; scheduling order changes and must be measured. A lost ACK can still cause bounded false suspicion under the existing design. This change must not increase that rate in the matched pilot. A malicious primary that falsely acknowledges progress or hides evidence remains outside the guarantee, as documented in the original HRW-PS limitations.

## Gates and matrix

The separate `results/final_hrw_ps_closure_v1/` campaign contains exactly **258 A2 cells**: primary 50, faults 24, freshness 16, required sources 16, PDR 16, margin 32, recovery timeout 64, weights 40. Every cell reuses the frozen C8 raw trace and effective scientific configuration hash. The first eight are density 20/100 × seed 710001 × normal/crash/ACK-stall/transient. They are part of 258.

Before any ninth cell, the runner requires:

1. All eight pilot cells verified by their output SHA-256 manifest.
2. Case identities and every committed/state decision match the corresponding corrected diagnostic cell; no unexplained security change.
3. No increase in false recovery activations.
4. Fewer normal status queries, and no query by a source after its progress ACK was delivered.
5. A separate full-trace density-100 ACK-stall control with instrumentation disabled, matching the pilot cell byte-for-byte for decisions, messages, consensus, evidence, qualifications and cases, and matching every scientific metric. It is outside the 258-cell matrix.

If any gate fails, stop expansion, preserve outputs and report the discrepancy. The runner executes one child per cell, checks 2 GiB available RAM and 20 GB disk reserve before each, saves atomic hashed outputs, and skips verified cells on resume. It has its own lock and cannot write to original Dataset C or the 16-cell diagnostic.

## Approved commands

Run from the repository root after committing the frozen implementation:

```powershell
$py = 'C:\Users\reemg\OneDrive\Desktop\master\6\v10\.venv\Scripts\python.exe'
& $py scripts/run_final_hrw_closure.py initialize
& $py scripts/run_final_hrw_closure.py validate
& $py scripts/run_final_hrw_closure.py run --max-cells 8
& $py scripts/run_final_hrw_closure.py verify
& $py scripts/run_final_hrw_closure.py resume
```

At eight verified cells the runner evaluates the pilot and instrumentation gates automatically. It never repeats a verified cell. Final composite analysis will reference 170 frozen A0, 154 frozen A1 and 258 new A2 cells with their distinct commits and hashes. Missing event-level duplicate metrics in historical A0/A1 remain explicitly unavailable.
