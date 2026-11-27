"""Immutable input and output DTOs for Sync Scheduler decisions."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from security_agent.sync.session_state import ActiveSyncSession


def _normalize_optional_utc(value: datetime | None, name: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, datetime):
        raise TypeError("{} must be a datetime or None.".format(name))
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("{} must be timezone-aware.".format(name))
    try:
        return value.astimezone(timezone.utc)
    except (OverflowError, ValueError) as error:
        raise ValueError("{} is outside the supported range.".format(name)) from error


@dataclass(frozen=True)
class PageErrorState:
    """Retry state for one page, identified without retaining its cursor."""

    page_error_key: str
    failure_count: int
    next_retry_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.page_error_key, str):
            raise TypeError("page_error_key must be text.")
        if not self.page_error_key.strip():
            raise ValueError("page_error_key must not be empty.")
        if type(self.failure_count) is not int:
            raise TypeError("failure_count must be an integer.")
        if self.failure_count < 1:
            raise ValueError("failure_count must be positive.")
        normalized = _normalize_optional_utc(self.next_retry_at, "next_retry_at")
        if normalized is None:
            raise ValueError("next_retry_at is required.")
        object.__setattr__(self, "next_retry_at", normalized)


@dataclass(frozen=True)
class SchedulerState:
    """Read-only source state containing only inputs needed by Scheduler."""

    source_id: int
    source_code: str
    source_enabled: bool
    needs_review: bool
    page_error: PageErrorState | None
    data_watermark: datetime | None = None
    last_success_at: datetime | None = None
    last_initial_completed_at: datetime | None = None
    last_incremental_completed_at: datetime | None = None
    last_reconciliation_completed_at: datetime | None = None
    last_reconciliation_upper_bound: datetime | None = None
    active_sync_session: ActiveSyncSession | None = None

    def __post_init__(self) -> None:
        if type(self.source_id) is not int:
            raise TypeError("source_id must be an integer.")
        if self.source_id < 1:
            raise ValueError("source_id must be positive.")
        if not isinstance(self.source_code, str):
            raise TypeError("source_code must be text.")
        if not self.source_code.strip():
            raise ValueError("source_code must not be empty.")
        if type(self.source_enabled) is not bool:
            raise TypeError("source_enabled must be a bool.")
        if type(self.needs_review) is not bool:
            raise TypeError("needs_review must be a bool.")

        for name in (
            "data_watermark",
            "last_success_at",
            "last_initial_completed_at",
            "last_incremental_completed_at",
            "last_reconciliation_completed_at",
            "last_reconciliation_upper_bound",
        ):
            object.__setattr__(
                self, name, _normalize_optional_utc(getattr(self, name), name)
            )

        if self.active_sync_session is not None and not isinstance(
            self.active_sync_session, ActiveSyncSession
        ):
            raise TypeError("active_sync_session must be ActiveSyncSession or None.")
        if self.page_error is not None and not isinstance(
            self.page_error, PageErrorState
        ):
            raise TypeError("page_error must be PageErrorState or None.")
        if self.page_error is not None and self.active_sync_session is None:
            raise ValueError("page_error requires an active sync session.")
        if self.active_sync_session is not None:
            if (
                self.active_sync_session.mode == "initial"
                and self.data_watermark is not None
            ):
                raise ValueError(
                    "An active initial session requires a null data_watermark."
                )
            if (
                self.active_sync_session.mode not in {"initial", "full_snapshot"}
                and self.data_watermark is None
            ):
                raise ValueError(
                    "An active non-initial session requires a data_watermark."
                )


class ScheduleAction(str, Enum):
    SOURCE_DISABLED = "SOURCE_DISABLED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    RETRY_PAGE = "RETRY_PAGE"
    CONTINUE_SESSION = "CONTINUE_SESSION"
    START_INITIAL = "START_INITIAL"
    START_INCREMENTAL = "START_INCREMENTAL"
    START_RECONCILIATION = "START_RECONCILIATION"
    START_FULL_SNAPSHOT = "START_FULL_SNAPSHOT"
    NOT_DUE = "NOT_DUE"
    UNSUPPORTED = "UNSUPPORTED"


_SESSION_ACTIONS = frozenset(
    {ScheduleAction.RETRY_PAGE, ScheduleAction.CONTINUE_SESSION}
)


@dataclass(frozen=True)
class ScheduleDecision:
    source_id: int
    action: ScheduleAction
    session_id: str | None = None
    reason: str | None = None
    page_error_key: str | None = None

    def __post_init__(self) -> None:
        if type(self.source_id) is not int:
            raise TypeError("source_id must be an integer.")
        if self.source_id < 1:
            raise ValueError("source_id must be positive.")
        if not isinstance(self.action, ScheduleAction):
            raise TypeError("action must be a ScheduleAction.")
        if self.action in _SESSION_ACTIONS:
            if not isinstance(self.session_id, str) or not self.session_id.strip():
                raise ValueError("session_id is required for this action.")
        elif self.session_id is not None:
            raise ValueError("session_id is only valid for session actions.")
        if self.action is ScheduleAction.RETRY_PAGE:
            if not isinstance(self.page_error_key, str) or not self.page_error_key.strip():
                raise ValueError("page_error_key is required for RETRY_PAGE.")
        elif self.page_error_key is not None:
            raise ValueError("page_error_key is only valid for RETRY_PAGE.")
        if self.reason is not None:
            if not isinstance(self.reason, str):
                raise TypeError("reason must be text or None.")
            if not self.reason.strip():
                raise ValueError("reason must not be empty when provided.")


__all__ = [
    "PageErrorState",
    "ScheduleAction",
    "ScheduleDecision",
    "SchedulerState",
]
