# Committee response matrix

| Question | Response | Evidence |
| --- | --- | --- |
| Why C8 and five validators? | These are frozen approved infrastructure settings; QB resolves to 4/5. | RSU8_INVARIANTS_REPORT.md; CAMPAIGN_SPEC.json |
| Is HRW new? | No. The research evaluates its integration as a primary–standby evidence coordinator. | FINAL_HRW_PS_SPECIFICATION.md; DOI 10.1109/90.663936 |
| Does A2 improve primary security? | A1 and A2 had identical pooled Method B confusion counts on the 50 shared traces; this does not establish general equivalence. | FINAL_ARCHITECTURE_SUMMARY.csv; FINAL_PAIRED_COMPARISONS.csv |
| Does A2 reduce communication? | No in these runs: 39.84 versus 30.02 attempted messages per case. | FINAL_COMMUNICATION_BREAKDOWN.csv |
| What happens under coordinator faults? | Corrected A2's mean recall is slightly above A1 under crash and ACK-stall, below A1 under transient delay for the four paired seeds per density; pre-QE failures remain separate. | FINAL_COORDINATOR_RECOVERY.csv; FINAL_DECISION_AVAILABILITY.csv |
| Was margin sensitivity included? | Yes: all 96 shifted cells plus 24 matched baseline reference cells; seven attack policies shifted, benign frozen. | FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv; FINAL_SENSITIVITY_AGGREGATES.csv |
| Were previous datasets changed? | Dataset B, original Dataset C, and the 16-cell diagnostic remain preserved; the final 258 A2 cells use a separate directory and commit. | ARCHIVE_VERIFICATION_REPORT.md; FINAL_PROVENANCE_MANIFEST.json |
