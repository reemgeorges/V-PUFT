"""Reference C100 random draw pairing for Phase 3 C8 equivalence."""

from __future__ import annotations

import random
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Iterable, Mapping


def central_availability_draws(case_open_times: Mapping[str, float], seed: int) -> dict[str, float]:
    """Assign seeded draws to the C6/C8 union in canonical case order."""
    rng = random.Random(int(seed) + 911)
    ordered = sorted(case_open_times.items(), key=lambda item: (float(item[1]), str(item[0])))
    return {str(case_id): rng.random() for case_id, _ in ordered}


@contextmanager
def paired_central_availability(draws: Mapping[str, float], cases: Iterable,
                                *, expected_seed: int):
    """Supply paired draws to C100 without changing its Bernoulli threshold."""
    import vpuft.architectures.centralized as centralized

    ordered = sorted(cases, key=lambda case: (case.opened_at, case.case_id))
    values = [float(draws[case.case_id]) for case in ordered]
    instances = []

    class DrawSequence:
        def __init__(self, seed):
            if int(seed) != int(expected_seed):
                raise ValueError(f"Unexpected C100 random seed: {seed}")
            self._values = tuple(values)
            self._index = 0
            instances.append(self)

        def random(self):
            if self._index >= len(self._values):
                raise RuntimeError("C100 requested more availability draws than planned")
            value = self._values[self._index]
            self._index += 1
            return value

    previous = centralized.random
    centralized.random = SimpleNamespace(Random=DrawSequence)
    try:
        yield
        if len(instances) != 1 or instances[0]._index != len(values):
            raise RuntimeError("C100 availability draw consumption did not match plan")
    finally:
        centralized.random = previous
