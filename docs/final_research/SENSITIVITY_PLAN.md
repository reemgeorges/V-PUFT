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

Recovery-timeout cells cover normal, coordinator-crash, ACK-then-stall, and transient-delay profiles. The reference timeout remains unfilled until a communication/resource pilot measures delivery and progress latency; the variants will be derived from that frozen value before any main run.

Margin variants apply one common offset to position offset, speed offset, replay, certificate tamper, flood, false DENM, and mixed. Benign remains 0.50. The attack-policy selection inside QE uses inferred runtime policy; ground truth is for offline scoring. Record Crypto Only, Weighted Only, Both, and Neither qualification pathways. No sensitivity value replaces the frozen baseline.

For each weight `i`, set `alpha_i_new = alpha_i × (1 + delta)` and every other `alpha_j_new = alpha_j × (1 - alpha_i_new)/(1 - alpha_i)` using full-precision Dataset B values. Validate nonnegativity, unit sum, exact selected relative change, and unchanged baseline config before running a variant.
