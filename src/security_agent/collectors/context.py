"""Immutable synchronization context passed to source collectors."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal


SyncMode = Literal["initial", "incremental", "reconciliation", "full_snapshot"]
SyncPhase = Literal[
    "initial_history",
    "initial_catchup",
    "incremental",
    "reconciliation",
    "full_snapshot",
]

_VALID_PHASES_BY_MODE = {
    "initial": frozenset({"initial_history", "initial_catchup"}),
    "incremental": frozenset({"incremental"}),
    "reconciliation": frozenset({"reconciliation"}),
    "full_snapshot": frozenset({"full_snapshot"}),
}


def _normalize_utc(value: datetime, field_name: str) -> datetime:
    if not isinstance(value, datetime):
        raise TypeError("{} must be a datetime.".format(field_name))
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("{} must be timezone-aware.".format(field_name))
    return value.astimezone(timezone.utc)


@dataclass(frozen=True)
class SyncContext:
    """Fixed phase and date-window parameters for one collector page request."""

    mode: SyncMode
    phase: SyncPhase
    session_id: str
    window_index: int
    window_start: datetime | None
    window_end: datetime | None
    historical_start: datetime | None = None
    initial_session_started_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.mode, str) or self.mode not in _VALID_PHASES_BY_MODE:
            raise ValueError("mode is not supported.")
        if not isinstance(self.phase, str) or self.phase not in _VALID_PHASES_BY_MODE[
            self.mode
        ]:
            raise ValueError("phase is not valid for mode.")
        if not isinstance(self.session_id, str):
            raise TypeError("session_id must be a string.")
        if not self.session_id.strip():
            raise ValueError("session_id must not be empty.")
        if type(self.window_index) is not int:
            raise TypeError("window_index must be an integer.")
        if self.window_index < 0:
            raise ValueError("window_index must not be negative.")

        if self.mode == "full_snapshot":
            if self.window_start is not None or self.window_end is not None:
                raise ValueError("full_snapshot context must not contain date windows.")
        else:
            if self.window_start is None or self.window_end is None:
                raise ValueError("date-window context requires both window bounds.")
            window_start = _normalize_utc(self.window_start, "window_start")
            window_end = _normalize_utc(self.window_end, "window_end")
            if window_start >= window_end:
                raise ValueError("window_start must be earlier than window_end.")
            object.__setattr__(self, "window_start", window_start)
            object.__setattr__(self, "window_end", window_end)

        for field_name in ("historical_start", "initial_session_started_at"):
            value = getattr(self, field_name)
            if value is not None:
                object.__setattr__(
                    self, field_name, _normalize_utc(value, field_name)
                )
