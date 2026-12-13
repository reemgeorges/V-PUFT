"""The closure runner keeps the approved 258 A2 matrix and eight-cell gate."""

from collections import Counter

from scripts.run_final_hrw_closure import _pilot_key, _planned


def test_final_a2_matrix_and_pilot_order_match_approved_counts():
    rows = _planned()
    assert len(rows) == 258
    assert all(row["architecture"] == "A2" and row["layout"] == "C8" for row in rows)
    assert len({row["planned_key"] for row in rows}) == 258
    assert all(_pilot_key(row) for row in rows[:8])
    assert not any(_pilot_key(row) for row in rows[8:])
    assert Counter(row["stage"] for row in rows) == {
        "primary": 50, "fault": 24, "freshness": 16,
        "required_sources": 16, "pdr": 16, "margin": 32,
        "recovery_timeout": 64, "weights": 40,
    }
    assert all(row["diagnostic_events_enabled"] == "true" for row in rows)
    assert all(row["reference_cell_id"] for row in rows)
    assert all(row["diagnostic_cell_id"] for row in rows[:8])
