from datetime import datetime, timedelta, timezone
import math

import pytest

from security_agent.sync.clock import FakeClock, SystemClock


def test_system_clock_returns_aware_utc_datetime():
    now = SystemClock().now()

    assert now.tzinfo is timezone.utc
    assert now.utcoffset() == timedelta(0)


def test_system_clock_monotonic_returns_number():
    value = SystemClock().monotonic()

    assert isinstance(value, (int, float))
    assert math.isfinite(value)


def test_fake_clock_normalizes_aware_initial_datetime_to_utc():
    initial = datetime(2026, 4, 5, 12, tzinfo=timezone(timedelta(hours=7)))
    clock = FakeClock(initial, initial_monotonic=42.5)

    assert clock.now() == datetime(2026, 4, 5, 5, tzinfo=timezone.utc)
    assert clock.now().tzinfo is timezone.utc
    assert clock.monotonic() == 42.5


def test_fake_clock_uses_zero_monotonic_default():
    clock = FakeClock(datetime(2026, 1, 1, tzinfo=timezone.utc))

    assert clock.monotonic() == 0.0


@pytest.mark.parametrize("initial", [datetime(2026, 1, 1), "2026-01-01"])
def test_fake_clock_rejects_naive_or_non_datetime_initial_time(initial):
    with pytest.raises((TypeError, ValueError), match="initial_utc"):
        FakeClock(initial)


def test_fake_clock_advances_wall_clock_without_advancing_monotonic():
    clock = FakeClock(datetime(2026, 1, 1, tzinfo=timezone.utc), 10)

    clock.advance_wall(12.5)

    assert clock.now() == datetime(2026, 1, 1, 0, 0, 12, 500000, tzinfo=timezone.utc)
    assert clock.monotonic() == 10


def test_fake_clock_can_move_wall_clock_backwards_independently():
    initial = datetime(2026, 1, 1, tzinfo=timezone.utc)
    clock = FakeClock(initial, 3)

    clock.advance_wall(-30)

    assert clock.now() == initial - timedelta(seconds=30)
    assert clock.monotonic() == 3


def test_fake_clock_advances_monotonic_without_advancing_wall_clock():
    initial = datetime(2026, 1, 1, tzinfo=timezone.utc)
    clock = FakeClock(initial, 10)

    clock.advance_monotonic(2.5)

    assert clock.now() == initial
    assert clock.monotonic() == 12.5


@pytest.mark.parametrize("seconds", [-1, -0.1])
def test_fake_clock_rejects_monotonic_time_moving_backwards(seconds):
    clock = FakeClock(datetime(2026, 1, 1, tzinfo=timezone.utc), 10)

    with pytest.raises(ValueError, match="must not be negative"):
        clock.advance_monotonic(seconds)

    assert clock.monotonic() == 10


@pytest.mark.parametrize("value", [True, float("inf"), float("nan"), -1])
def test_fake_clock_rejects_invalid_initial_monotonic_value(value):
    with pytest.raises((TypeError, ValueError), match="initial_monotonic"):
        FakeClock(datetime(2026, 1, 1, tzinfo=timezone.utc), value)
