"""HRW-PS recovery controls kept separate from frozen evidence configuration."""

from __future__ import annotations

from dataclasses import dataclass
import math


@dataclass(frozen=True, slots=True)
class HRWPSSettings:
    fault_profile: str = "normal"
    fault_target_validator_id: str = "rsu-1"
    delivery_timeout_seconds: float | None = None
    progress_timeout_seconds: float | None = None
    local_buffer_limit: int = 256

    def validate(self) -> None:
        if self.fault_profile not in {
            "normal", "coordinator_crash", "ack_then_stall", "transient_delay",
            "deliberate_omission",
        }:
            raise ValueError("Unsupported HRW-PS fault profile")
        if not self.fault_target_validator_id:
            raise ValueError("HRW-PS fault target validator ID is required")
        for value in (self.delivery_timeout_seconds, self.progress_timeout_seconds):
            if value is not None and (not math.isfinite(value) or value <= 0):
                raise ValueError("HRW-PS timeout must be positive and finite")
        if self.fault_profile != "normal" and (
            self.delivery_timeout_seconds is None or self.progress_timeout_seconds is None
        ):
            raise ValueError("Fault profile requires both calibrated timeouts")
        if self.local_buffer_limit < 1:
            raise ValueError("HRW-PS local buffer limit must be positive")

    @property
    def recovery_enabled(self) -> bool:
        return (self.delivery_timeout_seconds is not None
                and self.progress_timeout_seconds is not None)
