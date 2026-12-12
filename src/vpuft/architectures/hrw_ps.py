"""HRW-PS normal-path architecture; reactive recovery is added separately."""

from __future__ import annotations

from .distributed_extension import DistributedRSUExtendedVPUFT
from ..domain import EvidenceCase
from ..final_rsu8 import SENSING_ONLY, VALIDATORS
from ..hrw_assignment import canonical_subject_id, rank_validators
from ..hrw_recovery import HRWPSSettings


class DistributedHRWPSVPUFT(DistributedRSUExtendedVPUFT):
    name = "distributed_hrw_primary_standby_vpuft"

    def __init__(self, config, keys, *, settings: HRWPSSettings | None = None,
                 diagnostic_events_enabled: bool = False) -> None:
        if config.distributed_extension.coordinator_strategy != "hrw_primary_standby":
            raise ValueError("HRW-PS requires hrw_primary_standby strategy")
        if tuple(config.pbft.validators) != VALIDATORS or config.pbft.resolved_quorum != 4:
            raise ValueError("HRW-PS requires fixed five-validator 4/5 membership")
        if tuple(config.distributed_extension.sensing_only_rsu_ids) != SENSING_ONLY:
            raise ValueError("HRW-PS requires three fixed sensing-only RSUs")
        self.hrw_settings = settings or HRWPSSettings()
        self.diagnostic_events_enabled = diagnostic_events_enabled
        self.hrw_settings.validate()
        if self.hrw_settings.fault_target_validator_id not in config.pbft.validators:
            raise ValueError("HRW-PS fault target must be an authorized validator")
        super().__init__(config, keys)

    def _ranking(self, case: EvidenceCase) -> tuple[str, ...]:
        return rank_validators(canonical_subject_id(case.pseudonym),
                               tuple(self.config.pbft.validators))

    def _select_coordinator(self, case: EvidenceCase) -> str:
        return self._ranking(case)[0]

    def _select_standby(self, case: EvidenceCase) -> str:
        return self._ranking(case)[1]
