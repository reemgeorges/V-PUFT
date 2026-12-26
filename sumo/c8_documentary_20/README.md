# C8 documentary SUMO scenario

This small, self-contained Scenario 5 input was copied byte for byte from the
historical C8 density-20 scenario used for the real execution documentary run.
It has 20 explicit vehicles, seven scheduled attackers (35%), eight RSUs, and
the frozen 95-second SUMO configuration. The scientifically approved C8
positions are in `rsus.json`; the five validators are RSU-1 through RSU-5.

`scripts/record_real_execution_final.py` copies these files to a separate
output directory. For committee screen recording only, it can enlarge GUI
symbols and apply the network `netOffset=(500,500)` to visual POIs. The actual
detector uses `rsus.json` with that same offset in the unchanged scientific
runner. The display adjustment does not change traffic, attack schedules,
detector settings, evidence, or protocol behavior.

The verified documentary run at density 20 and seed 710002 generated 11,174
detection events with SHA-256
`c347e2dbf12748c9ebed28bda79c7a3c05af1baa04e4308ee7f37883195bc66d`.
This input is for a short demonstration, not a Dataset C replacement.
