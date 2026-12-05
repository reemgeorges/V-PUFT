# Phase 4 resource gate: blocked before pilot execution

At 2026-12-05 07:17 UTC, `main` was at `49661db628949d58ffee03ea188664b480b744c2`. The only worktree changes were the 15 pre-existing Chapter 5/Method B tracked and untracked files. All 15 still matched the timestamped pre-integration backup SHA-256 entries. No Phase 4 result, checkpoint, or pilot table directory existed.

The four requested pilot output files and their table directories were checked and did not exist:

1. `phase3_pilot_d60_c100.json` — density 60, seed 710001, C100 baseline.
2. `phase3_pilot_d60_distributed.json` — density 60, seed 710001, Distributed baseline.
3. `phase3_pilot_d100_pdr095.json` — density 100, seed 710002, Distributed `pdr_0.95`.
4. `phase3_pilot_d100_ablation_c.json` — density 100, seed 710002, Distributed `ablation_C_no_diversity_gates`.

The effective variant lookup was read-only verified: all three requested variant IDs retain RSU-1 through RSU-5 as validators, quorum 4/5, and the primary profile with optional signed Evidence Availability disabled. Baseline network PDR is 0.98; `pdr_0.95` sets it to 0.95. Ablation C uses `AblationQualificationAdapter` and is **not** a baseline or a changed historical result. The signed availability extension remains separate.

## Measured host gate

| Check | Observation | Required for pilots |
| --- | ---: | ---: |
| Free physical memory, first reading | 986,232 KiB (0.94 GiB) | At least 2,097,152 KiB (2 GiB) |
| Free physical memory, second reading | 683,420 KiB (0.65 GiB) | At least 2,097,152 KiB (2 GiB) |
| Installed visible memory | 16,437,376 KiB | Diagnostic |
| C: free storage | 67,567,128,576 bytes (62.93 GiB) | Maintain runner's 20 GB reserve |
| CPU load snapshot | 10% | Diagnostic only |

**Operational decision: NO-GO on this host at this time.** The user's 2 GiB pre-pilot memory requirement failed twice. No pilot process was started, no timeout or disk safeguard was weakened, and no full-campaign stage was launched. This is an operational resource decision, **not** a revision of preregistered scientific acceptance thresholds or historical outcomes.

No Phase 4 pilot measurements exist for parent runtime, peak memory, actual CSV bytes, classification, fixed opportunity detection, Decision Availability, protocol traffic, P95 E2E, PDR, or blockchain metrics. Therefore the Phase 3 provisional primary/sensitivity/ablation sizing cannot be recalculated into a reliable Phase 4 lower/central/upper estimate. The prior endpoint host-time range and uncertainty remain in `PHASE3_PRIMARY_BASELINE_AND_RESOURCE_GATE.md`; quoting it as a Phase 4 result would be misleading.

## Safe resumption

Free memory through ordinary host resource management, then confirm **at least 2 GiB immediately before each pilot**. Do not terminate applications or alter guardrails automatically. The benchmark enforces its 900-second per-cell cap and refuses existing output paths; the four outputs above must remain unused. Run the exact four bounded commands in the Phase 3 report, checking memory anew before each. Validate the saved `RUN_MANIFEST`, effective configuration and trace hashes, parent monotonic/performance clocks, OS peak working set after result transfer, actual seven-table CSV bytes, decision and opportunity metrics, and the separate variant labels. Then compute stage-specific runtime and disk scenarios with observed variation before reconsidering the operational GO/NO-GO gate.

Run from the main worktree when the resource gate passes:

```powershell
$python = 'C:\Users\reemg\OneDrive\Desktop\master\6\v10\.venv\Scripts\python.exe'
$manifest = 'C:\Users\reemg\OneDrive\Desktop\master\6\v10-rsu8-dual-architecture-2026-11-20\results\rsu8_rebaseline\TRACE_MANIFEST.json'
function Assert-VpuftPilotResources {
    if ((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory -lt 2097152) { throw 'Less than 2 GiB free physical memory' }
    if ((Get-PSDrive -Name C).Free -lt 20000000000) { throw 'Less than 20 GB free C: storage' }
}
Assert-VpuftPilotResources
& $python -m scripts.benchmark_rsu8_v5_primary_cell --archive-manifest $manifest --density 60 --seed 710001 --architecture C100 --output results/rsu8_v5_rebaseline/phase3_pilot_d60_c100.json
Assert-VpuftPilotResources
& $python -m scripts.benchmark_rsu8_v5_primary_cell --archive-manifest $manifest --density 60 --seed 710001 --architecture Distributed --output results/rsu8_v5_rebaseline/phase3_pilot_d60_distributed.json
Assert-VpuftPilotResources
& $python -m scripts.benchmark_rsu8_v5_primary_cell --archive-manifest $manifest --density 100 --seed 710002 --architecture Distributed --variant pdr_0.95 --output results/rsu8_v5_rebaseline/phase3_pilot_d100_pdr095.json
Assert-VpuftPilotResources
& $python -m scripts.benchmark_rsu8_v5_primary_cell --archive-manifest $manifest --density 100 --seed 710002 --architecture Distributed --variant ablation_C_no_diversity_gates --output results/rsu8_v5_rebaseline/phase3_pilot_d100_ablation_c.json
```

The primary original-evidence profile does not inherit signed-announcement/receipt protection against withholding known evidence. Neither profile establishes full Byzantine safety or implements VIEW-CHANGE/NEW-VIEW. No Chapter 5 or seminar claim was updated.
