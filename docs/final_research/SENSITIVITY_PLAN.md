# Six-factor preregistered sensitivity plan

All factors use the archived C8 trace matched by density and seed. Each variant changes one factor while other frozen settings remain at the reference. The exact 384 additional planned cells are in `results/final_rsu8_hrw_campaign/CAMPAIGN_SPEC.json`. No results have been inspected for Dataset C.

| Factor | Reference | Alternative levels | Architectures | Densities | Seeds | Additional cells |
|---|---|---|---|---|---|---:|
| Freshness | 15 s | 12 s, 30 s | A0/A1/A2 | 20, 100 | 710001–710004 | 48 |
| Position-offset required sources | 2 | 1, 3 | A0/A1/A2 | 20, 100 | 710001–710004 | 48 |
| Configured PDR | 0.98 | 0.95, 1.00 | A0/A1/A2 | 20, 100 | 710001–710004 | 48 |
| All seven attack-policy margins | frozen matrix | common shifts −0.10, −0.05, +0.05, +0.10 | A0/A1/A2 | 20, 100 | 710001–710004 | 96 |
| Recovery timeout | pilot-calibrated reference | 0.5×, 2× | A2 | 20, 100 | 710001–710004 | 64 |
| Evidence weights | exact frozen values | each of C/rho/F/Q/eta at −20%, +20%, others proportionally rescaled | A0/A2 | 20, 100 | 710001–710002 | 80 |

Recovery-timeout cells cover normal, coordinator-crash, ACK-then-stall, and transient-delay profiles. The reference delivery and progress timeouts were frozen before Dataset C at 0.094 s and 0.144 s from the A1 communication pilot. The variants scale both by 0.5 or 2 while retaining retry semantics. The measurement and selection rule are in `RECOVERY_TIMEOUT_CALIBRATION.md`.

Margin variants apply one common offset to position offset, speed offset, replay, certificate tamper, flood, false DENM, and mixed. Benign remains 0.50. The attack-policy selection inside QE uses inferred runtime policy; ground truth is for offline scoring. Record Crypto Only, Weighted Only, Both, and Neither qualification pathways. No sensitivity value replaces the frozen baseline.

In the current qualification code, the crypto-decisive pathway compares each qualifying supporting root's weight with the same policy `margin_threshold` used by the weighted-margin pathway, and also requires representative verifiability at least 0.95 and validity 1. Thus the margin sensitivity shifts both gates for Replay and Certificate Tamper. Runtime `EvidenceCase.attack_type` is derived from detector reason codes in `trace.py`; the original ground-truth attack type is retained separately in the trace payload for scoring.

For each weight `i`, set `alpha_i_new = alpha_i × (1 + delta)` and every other `alpha_j_new = alpha_j × (1 - alpha_i_new)/(1 - alpha_i)` using full-precision Dataset B values. Validate nonnegativity, unit sum, exact selected relative change, and unchanged baseline config before running a variant.
