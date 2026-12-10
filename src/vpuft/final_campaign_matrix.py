"""Preregistered Dataset C cell matrix; no results or outcome selection here."""

from __future__ import annotations

from itertools import product


DENSITIES = (20, 40, 60, 80, 100)
EXTREME_DENSITIES = (20, 100)
SEEDS_10 = tuple(range(710001, 710011))
SEEDS_4 = SEEDS_10[:4]
SEEDS_2 = SEEDS_10[:2]
ARCHITECTURES = ("A0", "A1", "A2")
FAULTS = ("coordinator_crash", "ack_then_stall", "transient_delay")


def _cell(stage: str, architecture: str, density: int, seed: int,
          *, fault_profile: str = "normal", sensitivity_factor: str = "",
          sensitivity_level: str = "baseline") -> dict[str, str | int]:
    return {"stage": stage, "architecture": architecture, "layout": "C8",
            "density": density, "seed": seed, "fault_profile": fault_profile,
            "sensitivity_factor": sensitivity_factor,
            "sensitivity_level": sensitivity_level}


def build_campaign_cells() -> list[dict[str, str | int]]:
    """Return all 582 additional cells, reusing matching baseline references."""
    cells = [_cell("primary", arch, density, seed)
             for density, seed, arch in product(DENSITIES, SEEDS_10, ARCHITECTURES)]
    cells.extend(_cell("fault", arch, density, seed, fault_profile=fault)
                 for arch, density, seed, fault in product(
                     ("A1", "A2"), EXTREME_DENSITIES, SEEDS_4, FAULTS))
    for stage, levels in (
        ("freshness", ("12s", "30s")),
        ("required_sources", ("1", "3")),
        ("pdr", ("0.95", "1.00")),
        ("margin", ("-0.10", "-0.05", "+0.05", "+0.10")),
    ):
        cells.extend(_cell(stage, arch, density, seed,
                           sensitivity_factor=stage, sensitivity_level=level)
                     for level, density, seed, arch in product(
                         levels, EXTREME_DENSITIES, SEEDS_4, ARCHITECTURES))
    cells.extend(_cell("recovery_timeout", "A2", density, seed,
                       fault_profile=fault, sensitivity_factor="recovery_timeout",
                       sensitivity_level=level)
                 for level, density, seed, fault in product(
                     ("0.5x", "2x"), EXTREME_DENSITIES, SEEDS_4, ("normal", *FAULTS)))
    cells.extend(_cell("weights", arch, density, seed,
                       sensitivity_factor="weights", sensitivity_level=f"{weight}:{shift}")
                 for weight, shift, density, seed, arch in product(
                     ("C", "rho", "F", "Q", "eta"), ("-0.20", "+0.20"),
                     EXTREME_DENSITIES, SEEDS_2, ("A0", "A2")))
    if len(cells) != 582 or len({tuple(cell.values()) for cell in cells}) != len(cells):
        raise RuntimeError("Preregistered final matrix is not 582 unique cells")
    return cells
