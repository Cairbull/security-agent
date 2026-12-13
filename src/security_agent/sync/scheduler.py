"""Pure source scheduling decisions, independent of persistence and execution."""

from datetime import datetime, timedelta, timezone
from typing import Protocol, Sequence

from security_agent.sync.clock import Clock
from security_agent.sync.policy import SyncPolicy
from security_agent.sync.scheduler_models import (
    ScheduleAction,
    ScheduleDecision,
    SchedulerState,
)


class SchedulerRepository(Protocol):
    """Read-only source for scheduler inputs.

    The SQLite implementation is provided by SqliteSchedulerRepository, which
    reads the persisted mode completion timestamps, review state, and page retry state.
    """

    def list_states(self) -> list[SchedulerState]:
        """Return source states in the order in which decisions are requested."""
        ...

    def get_state(self, source_code: str) -> SchedulerState | None:
        """Return one source state, or None when the source is not registered."""
        ...


class SyncScheduler:
    """Select one action per source without performing or persisting work."""

    def __init__(self, policy: SyncPolicy, clock: Clock) -> None:
        if not isinstance(policy, SyncPolicy):
            raise TypeError("policy must be a SyncPolicy.")
        if not callable(getattr(clock, "now", None)):
            raise TypeError("clock must provide now().")
        self._policy = policy
        self._clock = clock

    def schedule(
        self, states: Sequence[SchedulerState]
    ) -> list[ScheduleDecision]:
        if isinstance(states, (str, bytes)) or not isinstance(states, Sequence):
            raise TypeError("states must be a sequence of SchedulerState values.")
        if any(not isinstance(state, SchedulerState) for state in states):
            raise TypeError("states must contain only SchedulerState values.")

        now = _normalize_now(self._clock.now())
        return [self._decide(state, now) for state in states]

    def _decide(self, state: SchedulerState, now: datetime) -> ScheduleDecision:
        if not state.source_enabled:
            return ScheduleDecision(
                state.source_id,
                ScheduleAction.SOURCE_DISABLED,
                reason="source_disabled",
            )

        if state.source_code not in {
            "nvd",
            "cisa_kev",
            "nginx_security",
            "ubuntu_oval_cve_resolute",
        }:
            return ScheduleDecision(
                state.source_id,
                ScheduleAction.UNSUPPORTED,
                reason="source_not_supported_by_session_lifecycle",
            )

        if state.needs_review:
            return ScheduleDecision(
                state.source_id,
                ScheduleAction.NEEDS_REVIEW,
                reason="operator_review_required",
            )

        if state.page_error is not None:
            session_id = state.active_sync_session.session_id
            if state.page_error.next_retry_at <= now:
                return ScheduleDecision(
                    state.source_id,
                    ScheduleAction.RETRY_PAGE,
                    session_id=session_id,
                    page_error_key=state.page_error.page_error_key,
                    reason="page_retry_due",
                )
            return ScheduleDecision(
                state.source_id,
                ScheduleAction.NOT_DUE,
                reason="waiting_for_page_retry",
            )

        if state.active_sync_session is not None:
            return ScheduleDecision(
                state.source_id,
                ScheduleAction.CONTINUE_SESSION,
                session_id=state.active_sync_session.session_id,
                reason="active_session",
            )

        if state.source_code in {"cisa_kev", "nginx_security", "ubuntu_oval_cve_resolute"}:
            interval_seconds = (
                self._policy.schedule.cisa_kev_full_snapshot_interval_seconds
                if state.source_code == "cisa_kev"
                else self._policy.schedule.nginx_security_full_snapshot_interval_seconds
                if state.source_code == "nginx_security"
                else self._policy.schedule.ubuntu_oval_full_snapshot_interval_seconds
            )
            if state.last_success_at is None:
                return ScheduleDecision(
                    state.source_id,
                    ScheduleAction.START_INITIAL,
                    reason=(
                        "initial_full_snapshot_not_completed"
                        if state.source_code == "cisa_kev"
                        else "initial_nginx_security_snapshot_not_completed"
                        if state.source_code == "nginx_security"
                        else "initial_ubuntu_oval_snapshot_not_completed"
                    ),
                )
            if _is_due(now, state.last_success_at, interval_seconds):
                return ScheduleDecision(
                    state.source_id,
                    ScheduleAction.START_FULL_SNAPSHOT,
                    reason=(
                        "cisa_kev_full_snapshot_interval_elapsed"
                        if state.source_code == "cisa_kev"
                        else "nginx_security_full_snapshot_interval_elapsed"
                        if state.source_code == "nginx_security"
                        else "ubuntu_oval_full_snapshot_interval_elapsed"
                    ),
                )
            return ScheduleDecision(
                state.source_id,
                ScheduleAction.NOT_DUE,
                reason=(
                    "cisa_kev_full_snapshot_not_due"
                    if state.source_code == "cisa_kev"
                    else "nginx_security_full_snapshot_not_due"
                    if state.source_code == "nginx_security"
                    else "ubuntu_oval_full_snapshot_not_due"
                ),
            )

        if state.data_watermark is None:
            return ScheduleDecision(
                state.source_id,
                ScheduleAction.START_INITIAL,
                reason="initial_sync_not_completed",
            )

        incremental_baseline = (
            state.last_incremental_completed_at or state.last_initial_completed_at
        )
        incremental_due = _is_due(
            now,
            incremental_baseline,
            self._policy.schedule.incremental_interval,
        )
        if incremental_due:
            return ScheduleDecision(
                state.source_id,
                ScheduleAction.START_INCREMENTAL,
                reason="incremental_interval_elapsed",
            )

        reconciliation_baseline = (
            state.last_reconciliation_completed_at
            or state.last_initial_completed_at
        )
        if _is_due(
            now,
            reconciliation_baseline,
            self._policy.schedule.reconciliation_interval,
        ):
            return ScheduleDecision(
                state.source_id,
                ScheduleAction.START_RECONCILIATION,
                reason="reconciliation_interval_elapsed",
            )

        if incremental_baseline is None and reconciliation_baseline is None:
            reason = "completion_timestamp_unavailable"
        elif incremental_baseline is None:
            reason = "incremental_baseline_unavailable"
        elif reconciliation_baseline is None:
            reason = "reconciliation_baseline_unavailable"
        else:
            reason = "no_schedule_due"
        return ScheduleDecision(
            state.source_id,
            ScheduleAction.NOT_DUE,
            reason=reason,
        )


def _is_due(
    now: datetime, baseline: datetime | None, interval_seconds: int
) -> bool:
    if baseline is None:
        return False
    return now >= baseline + timedelta(seconds=interval_seconds)


def _normalize_now(value: datetime) -> datetime:
    if not isinstance(value, datetime):
        raise TypeError("Clock.now() must return a datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Clock.now() must return a timezone-aware datetime.")
    try:
        return value.astimezone(timezone.utc)
    except (OverflowError, ValueError) as error:
        raise ValueError("Clock.now() is outside the supported range.") from error


__all__ = ["SchedulerRepository", "SyncScheduler"]
