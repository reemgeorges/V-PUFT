"""Fault-injection wrapper for the frozen distributed-original coordinator.

This changes only explicitly faulted pilot/campaign cells. Normal A1 remains
the baseline DistributedRSUExtendedVPUFT implementation.
"""

from __future__ import annotations

from .distributed_extension import DistributedRSUExtendedVPUFT
from ..hrw_recovery import HRWPSSettings


class DistributedOriginalFaultVPUFT(DistributedRSUExtendedVPUFT):
    def __init__(self, config, keys, *, settings: HRWPSSettings) -> None:
        settings.validate()
        if settings.fault_profile not in {
            "coordinator_crash", "ack_then_stall", "transient_delay"
        }:
            raise ValueError("Original fault wrapper requires a campaign fault profile")
        if settings.fault_target_validator_id not in config.pbft.validators:
            raise ValueError("Fault target must be an authorized validator")
        self.original_fault_settings = settings
        super().__init__(config, keys)
