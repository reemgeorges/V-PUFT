# V-PUFT — final HRW-PS research release

V-PUFT evaluates evidence based vehicle trust in Scenario 5, the Urban Roundabout. The proposed architecture uses **HRW-Based Primary–Standby Evidence Coordination (HRW-PS)**. A centralized implementation (A0) and the original distributed implementation (A1) remain paired references for the final distributed implementation (A2).

## Approved scientific setup

| Item | Value |
|---|---|
| Layout | C8, eight RSUs |
| Validators | RSU-1 through RSU-5 |
| Sensing only | RSU-6 through RSU-8 |
| Fault budget and quorum | f = 1; QB = 4/5 |
| Case and freshness windows | 15 seconds each |
| Densities | 20, 40, 60, 80, 100 vehicles |
| Seeds | 710001–710010 at each density |
| Evaluation | Frozen evidence rules and Method B |

Each vehicle subject ranks the five validators with Highest Random Weight hashing. The first is its primary evidence coordinator and the second is its standby. The standby collects evidence only after a bounded recovery trigger. The original signed attestations, evidence qualification, validator requalification, PBFT style consensus, trust state machine, and ledger govern decisions. See [the final method](docs/final_research/FINAL_HRW_PS_SPECIFICATION.md) and [the master specification](docs/final_research/MASTER_PLAN.md).

## Results and thesis material

- [Scientific report](docs/final_research/VPUFT_Final_Research_Report.html), [Arabic methodology](docs/final_research/VPUFT_Final_Methodology_AR.md), [English methodology](docs/final_research/VPUFT_Final_Methodology_EN.md).
- [Chapter 5 PDF](docs/final_research/VPUFT_Final_Chapter5_AR.pdf), [Chapter 5 DOCX](docs/final_research/VPUFT_Final_Chapter5_AR.docx), [seminar slides](docs/final_research/VPUFT_Final_Seminar.pptx).
- [Final 582-position manifest](results/final_hrw_ps_closure_v1/RUN_MANIFEST_COMPOSITE.csv), [seed-level metrics](results/final_hrw_ps_closure_v1/FINAL_METRICS_BY_SEED.csv), [sensitivity summary](results/final_hrw_ps_closure_v1/FINAL_SENSITIVITY_SUMMARY.csv), [margin pathways](results/final_hrw_ps_closure_v1/FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv).
- [Provenance and SHA-256 manifest](results/final_hrw_ps_closure_v1/FINAL_PROVENANCE_MANIFEST.json), [completion audit](results/final_hrw_ps_closure_v1/FINAL_COMPLETION_AUDIT.json), [raw output storage map](results/final_hrw_ps_closure_v1/RAW_OUTPUT_BACKUP.json).
- [Supplementary reproducibility evidence](docs/final_research/supplementary_reproducibility/SUPPLEMENTARY_REPRODUCIBILITY_AR.md) includes validator load and communication accounting.

The composite contains 170 preserved A0 cells, 154 preserved A1 cells, and 258 corrected A2 cells. Its six sensitivity factors are freshness, required sources, PDR, margin thresholds, recovery timeout, and evidence weights. Historical Dataset B, the original Dataset C, and diagnostic runs remain separately identified in their provenance records. Large raw cell outputs and traces are stored locally at the locations recorded in the manifests; the compact Git repository does not claim to contain those large files.

## Video

[The earlier defense video](results/final_hrw_ps_defense_video/VPUFT_HRW_PS_Final_Defense_Demo.mp4) is a documented **visual replay of saved traces and logs**. Its [provenance](results/final_hrw_ps_defense_video/VIDEO_PROVENANCE.json) and [validation report](results/final_hrw_ps_defense_video/VIDEO_VALIDATION_REPORT_AR.md) describe what it shows. It is not a screen recording of live execution.

[The real execution video](results/real_execution_final_delivery/VPUFT_HRW_PS_Real_Execution_Demo.mp4) records a short, isolated SUMO-GUI/TraCI run followed by the approved V-PUFT HRW-PS code processing the newly generated trace. See its [Arabic validation report](results/real_execution_final_delivery/VIDEO_VALIDATION_REPORT_AR.md), [SHA-256 provenance](results/real_execution_final_delivery/VIDEO_PROVENANCE.json), and [preview frames](results/real_execution_final_delivery/preview_45s.png). The two stages are sequential; the video does not claim live protocol integration inside SUMO. The approved Dataset B and Dataset C cells were not rerun.

## Install and verify

Use the Python version specified in [pyproject.toml](pyproject.toml). Install the project and test dependencies in a virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m pytest -q tests/test_hrw_normal_path.py tests/test_final_trace_reuse.py
```

SUMO and its Python TraCI module are needed only to generate a new mobility trace. Follow [the experiment plan](docs/final_research/EXPERIMENT_PLAN.md) for the frozen inputs and [the practical closure report](docs/final_research/PRACTICAL_CLOSURE_REPORT_AR.md) for the exact saved campaign context. Reading the approved CSV and HTML files does not require rerunning experiments.

## Repository map

- `src/vpuft/`: scientific implementation, C8 configurations, evidence, HRW-PS, consensus, trust, and metrics.
- `configs/`: frozen configuration and C8 layout.
- `tests/`: unit and integration regression tests.
- `scripts/`: campaign verification, analysis, reporting, and documentary utilities.
- `sumo/c8_documentary_20/`: isolated 20-vehicle C8 input for a real screen-recorded demonstration.
- `results/final_rsu8_hrw_campaign/`: preserved original Dataset C and its verification records.
- `results/final_hrw_ps_closure_v1/`: corrected A2 results and final composite summaries.
- `docs/final_research/`: method, analysis, provenance, thesis, and defense material.

The C10 scalability study was closed without incorporation into this final C8 release. Previous stages remain accessible through Git history and the existing archive references.
