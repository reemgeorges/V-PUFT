# HRW-PS recovery timeout calibration

Status: reference timeout frozen for the preregistered Dataset C study.

The source is the preserved A1 C8 baseline pilots at densities 20, 60, and
100, seed 710001. The calibration script reads their delivered message times
and first qualification times. It does not read Recall, outcomes, or ground
truth to select a timeout. The machine-readable measurement is
`results/final_rsu8_hrw_campaign/HRW_TIMEOUT_PILOT_THREE_DENSITIES.json`.

Across 26,751 delivered evidence-hop samples, the measured p99.9 was
0.021699364 s and the maximum was 0.026865768 s. Across 788 first
qualification samples, the p99.9 time after the 15 s window was zero. The
predeclared rule takes twice the evidence-hop p99.9 plus 50 ms for delivery,
and the larger of twice that hop latency and post-window qualification p99.9
plus 100 ms for progress, rounded up to a millisecond. This gives a proposed
delivery timeout of 0.094 s and progress timeout of 0.144 s.

These are separate transport and progress bounds. Directed crash, ACK-stall,
transient-delay, and normal pilots have run at density 20; normal pilots also
ran at densities 60 and 100. Normal A2 pilots had zero recovery activations
at all three densities. The reference values are frozen at 0.094 s delivery
and 0.144 s progress before any Dataset C outcome is inspected. Sensitivity
Factor E will use 0.5x and 2x of the frozen reference
without changing retry semantics. The earlier density-20 recovery pilot is
invalid because a status callback from one case was bound to a later case;
its files are preserved, and the corrected pilot uses a distinct directory.
