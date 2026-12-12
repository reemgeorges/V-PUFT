# Committee response matrix

| Question | Response | Evidence |
| --- | --- | --- |
| Why C8 and five validators? | These are frozen approved infrastructure settings; QB resolves to 4/5. | RSU8_INVARIANTS_REPORT.md; CAMPAIGN_SPEC.json |
| Is HRW new? | No. The research evaluates its integration as a primary–standby evidence coordinator. | FINAL_HRW_PS_SPECIFICATION.md; DOI 10.1109/90.663936 |
| Does A2 improve primary security? | A1 and A2 had identical pooled Method B confusion counts on the 50 shared traces; this does not establish general equivalence. | FINAL_ARCHITECTURE_SUMMARY.csv; FINAL_PAIRED_COMPARISONS.csv |
| Does A2 reduce communication? | No in these runs: 45.48 versus 30.02 attempted messages per case. | FINAL_COMMUNICATION_BREAKDOWN.csv |
| What happens under coordinator faults? | Recovery activates, but A2's mean Method B recall was lower than A1's under all three tested fault profiles; pre-QE failures are separate. | FINAL_COORDINATOR_RECOVERY.csv; FINAL_DECISION_AVAILABILITY.csv |
| Was margin sensitivity included? | Yes: all 96 shifted cells plus 24 matched baseline reference cells; seven attack policies shifted, benign frozen. | FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv; FINAL_SENSITIVITY_AGGREGATES.csv |
| Were previous datasets changed? | Dataset B was preserved; Dataset C uses its own campaign directory and commit/trace hashes. | ARCHIVE_VERIFICATION_REPORT.md; FINAL_PROVENANCE_MANIFEST.json |
