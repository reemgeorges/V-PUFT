from types import SimpleNamespace

import pytest

from vpuft.final_central_crn import central_availability_draws, paired_central_availability


def test_union_case_draws_are_reproducible_and_ordered_by_open_time():
    times = {"case-b": 15.0, "case-a": 0.0, "case-c": 15.0}
    first = central_availability_draws(times, 710001)
    assert first == central_availability_draws(dict(reversed(list(times.items()))), 710001)
    assert set(first) == set(times)
    assert all(0 <= value < 1 for value in first.values())


def test_paired_draws_are_supplied_to_existing_central_rng():
    import vpuft.architectures.centralized as centralized

    before = centralized.random
    cases = [SimpleNamespace(case_id="case-b", opened_at=15.0),
             SimpleNamespace(case_id="case-a", opened_at=0.0)]
    draws = {"case-a": 0.1, "case-b": 0.9}
    with paired_central_availability(draws, cases, expected_seed=710912):
        rng = centralized.random.Random(710912)
        assert [rng.random(), rng.random()] == [0.1, 0.9]
    assert centralized.random is before
    with pytest.raises(ValueError, match="seed"):
        with paired_central_availability(draws, cases, expected_seed=710912):
            centralized.random.Random(1)
