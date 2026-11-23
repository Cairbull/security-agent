"""Sleep abstractions for real execution and deterministic tests."""

import math
import time
from typing import Protocol


class Sleeper(Protocol):
    """Wait for a duration without owning retry or backoff policy."""

    def sleep(self, seconds: float) -> None:
        ...


class SystemSleeper:
    """Sleeper that delegates to the standard library."""

    def sleep(self, seconds: float) -> None:
        time.sleep(_validate_seconds(seconds))


class FakeSleeper:
    """Sleeper that records requested durations without waiting."""

    def __init__(self) -> None:
        self.requested_sleeps: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.requested_sleeps.append(_validate_seconds(seconds))


def _validate_seconds(seconds: float) -> float:
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise TypeError("seconds must be a finite non-negative number.")
    try:
        normalized = float(seconds)
    except OverflowError as error:
        raise ValueError("seconds must be a finite non-negative number.") from error
    if not math.isfinite(normalized) or normalized < 0:
        raise ValueError("seconds must be a finite non-negative number.")
    return normalized
