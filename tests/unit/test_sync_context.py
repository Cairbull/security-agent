from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest

from security_agent.collectors.context import SyncContext


def _context(**overrides):
    values = {
        "mode": "initial",
        "phase": "initial_history",
        "session_id": "session-1",
        "window_index": 0,
        "window_start": datetime(2026, 1, 1, tzinfo=timezone.utc),
        "window_end": datetime(2026, 2, 1, tzinfo=timezone.utc),
        "historical_start": datetime(2026, 1, 1, tzinfo=timezone.utc),
        "initial_session_started_at": datetime(2026, 1, 2, tzinfo=timezone.utc),
    }
    values.update(overrides)
    return SyncContext(**values)


@pytest.mark.parametrize(
    "mode,phase",
    [
        ("initial", "initial_history"),
        ("initial", "initial_catchup"),
        ("incremental", "incremental"),
        ("reconciliation", "reconciliation"),
        ("full_snapshot", "full_snapshot"),
    ],
)
def test_context_accepts_valid_mode_phase_pairs(mode, phase):
    values = {}
    if mode == "full_snapshot":
        values.update(window_start=None, window_end=None, historical_start=None)
    context = _context(mode=mode, phase=phase, **values)

    assert context.mode == mode
    assert context.phase == phase


@pytest.mark.parametrize(
    "mode,phase",
    [
        ("initial", "incremental"),
        ("initial", "reconciliation"),
        ("incremental", "initial_history"),
        ("incremental", "initial_catchup"),
        ("reconciliation", "initial_history"),
        ("reconciliation", "incremental"),
        ("other", "incremental"),
    ],
)
def test_context_rejects_invalid_mode_phase_pairs(mode, phase):
    with pytest.raises(ValueError):
        _context(mode=mode, phase=phase)


@pytest.mark.parametrize("session_id", ["", " ", "\t\n"])
def test_context_rejects_empty_session_id(session_id):
    with pytest.raises(ValueError, match="session_id"):
        _context(session_id=session_id)


@pytest.mark.parametrize("window_index", [-1, True, 1.0, "1"])
def test_context_rejects_invalid_window_index(window_index):
    error = TypeError if type(window_index) is not int else ValueError
    with pytest.raises(error, match="window_index"):
        _context(window_index=window_index)


def test_context_rejects_non_string_session_id():
    with pytest.raises(TypeError, match="session_id"):
        _context(session_id=1)


def test_context_rejects_naive_required_and_optional_datetimes():
    naive = datetime(2026, 1, 1)

    with pytest.raises(ValueError, match="timezone-aware"):
        _context(window_start=naive)
    with pytest.raises(ValueError, match="timezone-aware"):
        _context(historical_start=naive)


def test_context_normalizes_all_aware_datetimes_to_utc():
    plus_two = timezone(timedelta(hours=2))
    context = _context(
        window_start=datetime(2026, 1, 1, 2, tzinfo=plus_two),
        window_end=datetime(2026, 2, 1, 2, tzinfo=plus_two),
        historical_start=datetime(2026, 1, 1, 2, tzinfo=plus_two),
        initial_session_started_at=datetime(2026, 1, 2, 2, tzinfo=plus_two),
    )

    assert context.window_start == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert context.window_end == datetime(2026, 2, 1, tzinfo=timezone.utc)
    assert context.historical_start == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert context.initial_session_started_at == datetime(
        2026, 1, 2, tzinfo=timezone.utc
    )


def test_context_rejects_reversed_or_equal_window_bounds():
    start = datetime(2026, 2, 1, tzinfo=timezone.utc)
    end = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="window_start"):
        _context(window_start=start, window_end=end)
    with pytest.raises(ValueError, match="window_start"):
        _context(window_start=start, window_end=start)


def test_context_is_immutable():
    context = _context()

    with pytest.raises(FrozenInstanceError):
        context.mode = "incremental"


def test_full_snapshot_context_has_no_date_windows():
    context = _context(
        mode="full_snapshot",
        phase="full_snapshot",
        window_start=None,
        window_end=None,
        historical_start=None,
        initial_session_started_at=None,
    )

    assert context.window_start is None
    assert context.window_end is None


def test_full_snapshot_context_rejects_date_windows():
    with pytest.raises(ValueError, match="must not contain date windows"):
        _context(mode="full_snapshot", phase="full_snapshot")
