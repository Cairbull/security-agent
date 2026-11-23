"""UTC wall-clock and monotonic-time abstractions for synchronization."""

from datetime import datetime, timedelta, timezone
import math
import time
from typing import Protocol


class Clock(Protocol):
    """Provide wall-clock UTC time and elapsed-time measurements."""

    def now(self) -> datetime:
        """Return the current timezone-aware UTC datetime."""
        ...

    def monotonic(self) -> float:
        """Return a monotonic value suitable for measuring durations."""
        ...


class SystemClock:
    """Clock backed by the system UTC wall clock and monotonic clock."""

    def now(self) -> datetime:
        return datetime.now(timezone.utc)

    def monotonic(self) -> float:
        return time.monotonic()


class FakeClock:
    """Independently controllable wall-clock and monotonic values for tests."""

    def __init__(
        self,
        initial_utc: datetime,
        initial_monotonic: float = 0.0,
    ) -> None:
        self._wall_time = _normalize_aware_datetime(initial_utc)
        self._monotonic_time = _validate_monotonic_value(initial_monotonic)

    def now(self) -> datetime:
        return self._wall_time

    def monotonic(self) -> float:
        return self._monotonic_time

    def advance_wall(self, seconds: float) -> None:
        """Move UTC wall time; negative values model a wall-clock correction."""
        duration = _validate_seconds(seconds, "seconds", allow_negative=True)
        try:
            self._wall_time += timedelta(seconds=duration)
        except (OverflowError, ValueError) as error:
            raise ValueError(
                "Wall-clock advancement is outside the supported range."
            ) from error

    def advance_monotonic(self, seconds: float) -> None:
        """Advance elapsed time; monotonic time cannot move backwards."""
        duration = _validate_seconds(seconds, "seconds")
        next_value = self._monotonic_time + duration
        if not math.isfinite(next_value):
            raise ValueError("Monotonic time must remain finite.")
        self._monotonic_time = next_value


def _normalize_aware_datetime(value: datetime) -> datetime:
    if not isinstance(value, datetime):
        raise TypeError("initial_utc must be a datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("initial_utc must be timezone-aware.")
    try:
        return value.astimezone(timezone.utc)
    except (OverflowError, ValueError) as error:
        raise ValueError("initial_utc is outside the supported range.") from error


def _validate_monotonic_value(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("initial_monotonic must be a finite non-negative number.")
    try:
        normalized = float(value)
    except OverflowError as error:
        raise ValueError(
            "initial_monotonic must be a finite non-negative number."
        ) from error
    if not math.isfinite(normalized) or normalized < 0:
        raise ValueError("initial_monotonic must be a finite non-negative number.")
    return normalized


def _validate_seconds(
    value: float, name: str, *, allow_negative: bool = False
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("{} must be a finite number of seconds.".format(name))
    try:
        normalized = float(value)
    except OverflowError as error:
        raise ValueError("{} must be finite.".format(name)) from error
    if not math.isfinite(normalized):
        raise ValueError("{} must be finite.".format(name))
    if not allow_negative and normalized < 0:
        raise ValueError("{} must not be negative.".format(name))
    return normalized
