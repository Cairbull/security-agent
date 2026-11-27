"""Versioned representation and JSON codec for active synchronization state."""

from dataclasses import dataclass, fields
from datetime import datetime, timedelta, timezone
import json
from typing import Any

from security_agent.collectors.context import SyncMode, SyncPhase
from security_agent.sync.errors import SyncStateConsistencyError
from security_agent.sync.policy import SUPPORTED_NVD_MAX_WINDOW_DAYS


SESSION_FORMAT_VERSION = 1
MAX_NVD_WINDOW = timedelta(days=SUPPORTED_NVD_MAX_WINDOW_DAYS)

_FIELD_NAMES = frozenset(
    {
        "version",
        "session_id",
        "mode",
        "phase",
        "window_index",
        "window_start",
        "window_end",
        "created_at",
        "historical_start",
        "history_upper_bound",
        "catchup_start",
        "catchup_upper_bound",
        "target_watermark",
        "incremental_start",
        "incremental_overlap_days",
        "reconciliation_upper_bound",
        "reconciliation_start",
        "reconciliation_overlap_days",
    }
)

_DATETIME_FIELDS = (
    "window_start",
    "window_end",
    "created_at",
    "historical_start",
    "history_upper_bound",
    "catchup_start",
    "catchup_upper_bound",
    "target_watermark",
    "incremental_start",
    "reconciliation_upper_bound",
    "reconciliation_start",
)

_VALID_PHASES_BY_MODE = {
    "initial": frozenset({"initial_history", "initial_catchup"}),
    "incremental": frozenset({"incremental"}),
    "reconciliation": frozenset({"reconciliation"}),
    "full_snapshot": frozenset({"full_snapshot"}),
}


class SyncSessionFormatError(SyncStateConsistencyError):
    """Persisted active session state is malformed or unsupported."""


def _normalize_datetime(value: datetime, field_name: str) -> datetime:
    if not isinstance(value, datetime):
        raise SyncSessionFormatError(
            "{} must be a datetime or None.".format(field_name)
        )
    if value.tzinfo is None or value.utcoffset() is None:
        raise SyncSessionFormatError("{} must be timezone-aware.".format(field_name))
    try:
        return value.astimezone(timezone.utc)
    except (OverflowError, ValueError) as error:
        raise SyncSessionFormatError(
            "{} is outside the supported range.".format(field_name)
        ) from error


def _require_datetime(
    value: Any, field_name: str, *, required: bool
) -> datetime | None:
    if value is None:
        if required:
            raise SyncSessionFormatError(
                "{} is required for this phase.".format(field_name)
            )
        return None
    return _normalize_datetime(value, field_name)


@dataclass(frozen=True)
class ActiveSyncSession:
    """Immutable active sync plan; the Collector page cursor is stored elsewhere."""

    version: int
    session_id: str
    mode: SyncMode
    phase: SyncPhase
    window_index: int
    window_start: datetime | None
    window_end: datetime | None
    created_at: datetime
    historical_start: datetime | None = None
    history_upper_bound: datetime | None = None
    catchup_start: datetime | None = None
    catchup_upper_bound: datetime | None = None
    target_watermark: datetime | None = None
    incremental_start: datetime | None = None
    incremental_overlap_days: int | None = None
    reconciliation_upper_bound: datetime | None = None
    reconciliation_start: datetime | None = None
    reconciliation_overlap_days: int | None = None

    def __post_init__(self) -> None:
        if type(self.version) is not int:
            raise SyncSessionFormatError("version must be an integer.")
        if self.version != SESSION_FORMAT_VERSION:
            raise SyncSessionFormatError("Unsupported active session version.")
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise SyncSessionFormatError("session_id must be non-empty text.")
        if not isinstance(self.mode, str) or self.mode not in _VALID_PHASES_BY_MODE:
            raise SyncSessionFormatError("mode is not supported.")
        if not isinstance(self.phase, str) or self.phase not in _VALID_PHASES_BY_MODE[
            self.mode
        ]:
            raise SyncSessionFormatError("phase is not valid for mode.")
        if type(self.window_index) is not int:
            raise SyncSessionFormatError("window_index must be an integer.")
        if self.window_index < 0:
            raise SyncSessionFormatError("window_index must not be negative.")

        for field_name in _DATETIME_FIELDS:
            required = field_name == "created_at" or (
                field_name in {"window_start", "window_end"}
                and self.mode != "full_snapshot"
            )
            value = _require_datetime(
                getattr(self, field_name), field_name, required=required
            )
            object.__setattr__(self, field_name, value)

        if self.mode == "full_snapshot":
            if self.window_start is not None or self.window_end is not None:
                raise SyncSessionFormatError(
                    "Full snapshot sessions must not contain date windows."
                )
        elif self.window_start >= self.window_end:
            raise SyncSessionFormatError(
                "window_start must be earlier than window_end."
            )
        if (
            self.mode != "full_snapshot"
            and self.window_end - self.window_start > MAX_NVD_WINDOW
        ):
            raise SyncSessionFormatError("NVD window must not exceed 120 days.")

        if self.reconciliation_overlap_days is not None:
            if type(self.reconciliation_overlap_days) is not int:
                raise SyncSessionFormatError(
                    "reconciliation_overlap_days must be an integer or None."
                )
            if self.reconciliation_overlap_days < 0:
                raise SyncSessionFormatError(
                    "reconciliation_overlap_days must not be negative."
                )
        if self.incremental_overlap_days is not None:
            if type(self.incremental_overlap_days) is not int:
                raise SyncSessionFormatError(
                    "incremental_overlap_days must be an integer or None."
                )
            if self.incremental_overlap_days < 0:
                raise SyncSessionFormatError(
                    "incremental_overlap_days must not be negative."
                )

        self._validate_phase_fields()

    def _validate_phase_fields(self) -> None:
        required_by_phase = {
            "initial_history": ("historical_start", "history_upper_bound"),
            "initial_catchup": (
                "historical_start",
                "history_upper_bound",
                "catchup_start",
                "catchup_upper_bound",
            ),
            "incremental": (
                "incremental_start",
                "target_watermark",
                "incremental_overlap_days",
            ),
            "reconciliation": (
                "reconciliation_start",
                "reconciliation_upper_bound",
                "reconciliation_overlap_days",
            ),
            "full_snapshot": (),
        }
        for field_name in required_by_phase[self.phase]:
            if getattr(self, field_name) is None:
                raise SyncSessionFormatError(
                    "{} is required for phase {}.".format(field_name, self.phase)
                )

        allowed_fields_by_phase = {
            "initial_history": {"historical_start", "history_upper_bound"},
            "initial_catchup": {
                "historical_start",
                "history_upper_bound",
                "catchup_start",
                "catchup_upper_bound",
            },
            "incremental": {
                "incremental_start",
                "target_watermark",
                "incremental_overlap_days",
            },
            "reconciliation": {
                "reconciliation_start",
                "reconciliation_upper_bound",
                "reconciliation_overlap_days",
            },
            "full_snapshot": set(),
        }
        phase_fields = {
            "historical_start",
            "history_upper_bound",
            "catchup_start",
            "catchup_upper_bound",
            "target_watermark",
            "incremental_start",
            "incremental_overlap_days",
            "reconciliation_upper_bound",
            "reconciliation_start",
            "reconciliation_overlap_days",
        }
        unexpected = {
            name
            for name in phase_fields - allowed_fields_by_phase[self.phase]
            if getattr(self, name) is not None
        }
        if unexpected:
            raise SyncSessionFormatError(
                "Fields are not valid for phase {}: {}.".format(
                    self.phase, ", ".join(sorted(unexpected))
                )
            )

        if self.mode == "full_snapshot":
            return

        for start_name, end_name in (
            ("historical_start", "history_upper_bound"),
            ("catchup_start", "catchup_upper_bound"),
            ("reconciliation_start", "reconciliation_upper_bound"),
        ):
            start = getattr(self, start_name)
            end = getattr(self, end_name)
            if start is not None and end is not None and start >= end:
                raise SyncSessionFormatError(
                    "{} must be earlier than {}.".format(start_name, end_name)
                )

        phase_bounds = {
            "initial_history": ("historical_start", "history_upper_bound"),
            "initial_catchup": ("catchup_start", "catchup_upper_bound"),
            "incremental": ("incremental_start", "target_watermark"),
            "reconciliation": ("reconciliation_start", "reconciliation_upper_bound"),
        }
        phase_start_name, phase_end_name = phase_bounds[self.phase]
        phase_start = (
            getattr(self, phase_start_name) if phase_start_name is not None else None
        )
        phase_end = getattr(self, phase_end_name)
        if phase_start is not None and phase_start >= phase_end:
            raise SyncSessionFormatError(
                "{} must be earlier than {}.".format(
                    phase_start_name, phase_end_name
                )
            )
        if phase_start is not None and self.window_start < phase_start:
            raise SyncSessionFormatError(
                "window_start precedes the fixed phase start."
            )
        if self.window_end > phase_end:
            raise SyncSessionFormatError("window_end exceeds the fixed phase end.")

        if self.phase == "initial_catchup" and self.catchup_start != self.created_at:
            raise SyncSessionFormatError(
                "catchup_start must equal the initial session creation time."
            )


def serialize_active_sync_session(session: ActiveSyncSession) -> str:
    """Serialize a validated session as deterministic canonical JSON."""
    if not isinstance(session, ActiveSyncSession):
        raise SyncSessionFormatError("session must be an ActiveSyncSession.")

    values: dict[str, Any] = {}
    for field in fields(session):
        value = getattr(session, field.name)
        if isinstance(value, datetime):
            value = value.astimezone(timezone.utc).isoformat(
                timespec="microseconds"
            ).replace("+00:00", "Z")
        values[field.name] = value
    try:
        return json.dumps(
            values,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError, OverflowError) as error:
        raise SyncSessionFormatError("Active session cannot be serialized.") from error


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SyncSessionFormatError("Active session JSON has duplicate keys.")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise SyncSessionFormatError(
        "Active session JSON contains invalid number {}.".format(value)
    )


def _parse_datetime(value: Any, field_name: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SyncSessionFormatError(
            "{} must be an ISO 8601 string or null.".format(field_name)
        )
    timestamp = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError as error:
        raise SyncSessionFormatError(
            "{} is not a valid ISO 8601 timestamp.".format(field_name)
        ) from error
    return _normalize_datetime(parsed, field_name)


def deserialize_active_sync_session(payload: str) -> ActiveSyncSession:
    """Parse persisted active-session JSON, failing closed on any format error."""
    if not isinstance(payload, str):
        raise SyncSessionFormatError("active session payload must be text.")
    try:
        data = json.loads(
            payload,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except SyncSessionFormatError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as error:
        raise SyncSessionFormatError("Active session JSON is malformed.") from error

    if not isinstance(data, dict):
        raise SyncSessionFormatError("Active session JSON root must be an object.")
    keys = set(data)
    missing = _FIELD_NAMES - keys
    unexpected = keys - _FIELD_NAMES
    if missing:
        raise SyncSessionFormatError(
            "Active session JSON is missing fields: {}.".format(
                ", ".join(sorted(missing))
            )
        )
    if unexpected:
        raise SyncSessionFormatError(
            "Active session JSON has unexpected fields: {}.".format(
                ", ".join(sorted(unexpected))
            )
        )

    for field_name in _DATETIME_FIELDS:
        data[field_name] = _parse_datetime(data[field_name], field_name)
    try:
        return ActiveSyncSession(**data)
    except SyncSessionFormatError:
        raise
    except (TypeError, ValueError, OverflowError) as error:
        raise SyncSessionFormatError(
            "Active session JSON has invalid values."
        ) from error
