"""Lease acquisition and fencing checks for source synchronization."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterator
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.engine import Connection, Engine

from security_agent.sources.models import Source, SourceRun, SourceSyncState, SyncPageError
from security_agent.sources.store import SourceNotFoundError
from security_agent.sync.errors import (
    SyncAlreadyRunningError,
    SyncConfigurationError,
    SyncLeaseLostError,
    SyncNeedsReviewError,
    SyncSourceDisabledError,
    SyncStaleDecisionError,
    SyncStateConsistencyError,
)
from security_agent.sync.clock import Clock
from security_agent.sync.policy import SyncPolicy
from security_agent.sync.scheduler_models import ScheduleAction, ScheduleDecision
from security_agent.sync.page_errors import make_page_error_key
from security_agent.sync.session_state import (
    ActiveSyncSession,
    SESSION_FORMAT_VERSION,
    SyncSessionFormatError,
    deserialize_active_sync_session,
    serialize_active_sync_session,
)


LEASE_DURATION = timedelta(minutes=5)
NVD_HISTORY_START = datetime(1999, 1, 1, tzinfo=timezone.utc)

_FULL_SNAPSHOT_SOURCE_LABELS = {
    "cisa_kev": "CISA KEV",
    "nginx_security": "NGINX Security",
    "ubuntu_oval_cve_resolute": "Ubuntu OVAL",
}
_FULL_SNAPSHOT_INTERVAL_FIELDS = {
    "cisa_kev": "cisa_kev_full_snapshot_interval_seconds",
    "nginx_security": "nginx_security_full_snapshot_interval_seconds",
    "ubuntu_oval_cve_resolute": "ubuntu_oval_full_snapshot_interval_seconds",
}


def _full_snapshot_source_label(source_code: str) -> str:
    return _FULL_SNAPSHOT_SOURCE_LABELS[source_code]


def _full_snapshot_interval_seconds(schedule, source_code: str) -> int:
    field = _FULL_SNAPSHOT_INTERVAL_FIELDS[source_code]
    return getattr(schedule, field)


@dataclass(frozen=True)
class _LeaseAcquisition:
    source_id: int
    source_run_id: int
    cursor: str | None
    lease_expires_at: str
    session: ActiveSyncSession | None = None


@contextmanager
def _begin_immediate(engine: Engine) -> Iterator[Connection]:
    """Open a short SQLite write transaction with an immediate lock."""
    with engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            yield connection
        except BaseException:
            connection.rollback()
            raise
        else:
            connection.commit()


def _start_source_run(
    engine: Engine,
    source_code: str,
    *,
    max_pages: int,
    decision: ScheduleDecision | None = None,
    policy: SyncPolicy | None = None,
    clock: Clock | None = None,
) -> _LeaseAcquisition:
    """Validate and atomically create a run with a new lease."""
    _validate_start_arguments(source_code, max_pages)

    source = Source.__table__
    state = SourceSyncState.__table__
    run = SourceRun.__table__

    with _begin_immediate(engine) as connection:
        source_row = connection.execute(
            select(source.c.id, source.c.code, source.c.enabled).where(
                source.c.code == source_code
            )
        ).one_or_none()
        if source_row is None:
            raise SourceNotFoundError("Unknown source code.")
        state_row = connection.execute(
            select(
                state.c.status,
                state.c.cursor,
                state.c.active_run_id,
                state.c.lease_expires_at,
                state.c.consecutive_failures,
                state.c.last_error_code,
                state.c.needs_review,
                state.c.data_watermark,
                state.c.last_success_at,
                state.c.last_initial_completed_at,
                state.c.last_incremental_completed_at,
                state.c.last_reconciliation_completed_at,
                state.c.last_reconciliation_upper_bound,
                state.c.active_sync_session,
            ).where(state.c.source_id == source_row.id)
        ).mappings().one_or_none()
        if state_row is None:
            raise SyncStateConsistencyError(
                "Source has no SourceSyncState row."
            )

        scheduled_now = None
        session = None
        if decision is not None:
            if policy is None or clock is None:
                raise SyncConfigurationError(
                    "Scheduled execution requires policy and clock."
                )
            if decision.source_id != source_row.id:
                raise SyncStaleDecisionError(
                    "Scheduled decision belongs to a different source."
                )
            scheduled_now = _normalize_utc(clock.now(), "clock.now()")

        now = datetime.now(timezone.utc)
        now_text = _format_utc_timestamp(now)
        lease_expires_at = _format_utc_timestamp(now + LEASE_DURATION)
        active_run_id = state_row["active_run_id"]
        stored_expiry = state_row["lease_expires_at"]
        consecutive_failures = state_row["consecutive_failures"]
        last_error_code = state_row["last_error_code"]

        if (active_run_id is None) != (stored_expiry is None):
            raise SyncStateConsistencyError(
                "Lease owner and expiry must either both be set or both be empty."
            )

        if active_run_id is not None:
            old_run = connection.execute(
                select(run.c.id, run.c.source_id, run.c.status).where(
                    run.c.id == active_run_id
                )
            ).mappings().one_or_none()
            if old_run is None or old_run["source_id"] != source_row.id:
                raise SyncStateConsistencyError(
                    "Active SourceRun is missing or belongs to another source."
                )

            expiry = _parse_lease_expiry(stored_expiry)
            if expiry > now:
                if old_run["status"] != "running":
                    raise SyncStateConsistencyError(
                        "Unexpired lease points to a non-running SourceRun."
                    )
                raise SyncAlreadyRunningError("Source already has an active run.")

        if not source_row.enabled:
            raise SyncSourceDisabledError("Source is disabled.")
        if state_row["needs_review"] and (
            source_row.code == "nvd"
            or (
                source_row.code
                in {"cisa_kev", "nginx_security", "ubuntu_oval_cve_resolute"}
                and decision is not None
            )
        ):
            raise SyncNeedsReviewError("Source requires operator review.")

        if decision is not None:
            session = _validate_scheduled_action(
                connection,
                source_id=source_row.id,
                source_code=source_row.code,
                enabled=bool(source_row.enabled),
                state=state_row,
                decision=decision,
                policy=policy,
                now=scheduled_now,
            )

        cursor = state_row["cursor"]
        session_payload = state_row["active_sync_session"]
        if decision is not None:
            if decision.action in {
                ScheduleAction.START_INITIAL,
                ScheduleAction.START_INCREMENTAL,
                ScheduleAction.START_RECONCILIATION,
                ScheduleAction.START_FULL_SNAPSHOT,
            }:
                session = _create_active_session(
                    decision.action,
                    source_code=source_row.code,
                    state=state_row,
                    policy=policy,
                    now=scheduled_now,
                )
                session_payload = serialize_active_sync_session(session)
                cursor = None
        if active_run_id is not None:
            if old_run["status"] == "running":
                connection.execute(
                    update(run)
                    .where(run.c.id == active_run_id)
                    .where(run.c.source_id == source_row.id)
                    .where(run.c.status == "running")
                    .values(
                        status="failed",
                        finished_at=now_text,
                        error_code="RUN_INTERRUPTED",
                    )
                )
                consecutive_failures += 1
                last_error_code = "RUN_INTERRUPTED"

        new_run_id = connection.execute(
            run.insert()
            .values(
                source_id=source_row.id,
                started_at=now_text,
                status="running",
                records_received=0,
                records_processed=0,
                records_created=0,
                records_updated=0,
            )
            .returning(run.c.id)
        ).scalar_one()

        state_values = {
            "status": "running",
            "active_run_id": new_run_id,
            "lease_expires_at": lease_expires_at,
            "last_attempt_at": now_text,
            "updated_at": now_text,
            "consecutive_failures": consecutive_failures,
            "last_error_code": last_error_code,
        }
        if decision is not None and decision.action in {
            ScheduleAction.START_INITIAL,
            ScheduleAction.START_INCREMENTAL,
            ScheduleAction.START_RECONCILIATION,
            ScheduleAction.START_FULL_SNAPSHOT,
        }:
            state_values.update(active_sync_session=session_payload, cursor=None)
        connection.execute(
            update(state)
            .where(state.c.source_id == source_row.id)
            .values(**state_values)
        )

        return _LeaseAcquisition(
            source_id=source_row.id,
            source_run_id=new_run_id,
            cursor=cursor,
            lease_expires_at=lease_expires_at,
            session=session,
        )


def _verify_lease(
    connection: Connection,
    *,
    source_id: int,
    source_run_id: int,
) -> None:
    """Verify fencing and lease ownership inside the caller's transaction.

    Call this using the same connection and transaction as the protected write.
    """
    if not connection.in_transaction():
        raise SyncConfigurationError(
            "Lease verification requires the caller's active transaction."
        )

    state = SourceSyncState.__table__
    run = SourceRun.__table__
    state_row = connection.execute(
        select(state.c.active_run_id, state.c.lease_expires_at).where(
            state.c.source_id == source_id
        )
    ).mappings().one_or_none()
    if state_row is None or state_row["active_run_id"] != source_run_id:
        raise SyncLeaseLostError("This run no longer owns the source lease.")

    run_row = connection.execute(
        select(run.c.source_id, run.c.status).where(run.c.id == source_run_id)
    ).mappings().one_or_none()
    if run_row is None or run_row["source_id"] != source_id:
        raise SyncLeaseLostError("SourceRun does not belong to this source.")
    if run_row["status"] != "running":
        raise SyncLeaseLostError("SourceRun is no longer running.")

    expiry = _parse_lease_expiry(state_row["lease_expires_at"])
    if expiry <= datetime.now(timezone.utc):
        raise SyncLeaseLostError("Source lease has expired.")


def _validate_scheduled_action(
    connection: Connection,
    *,
    source_id: int,
    source_code: str,
    enabled: bool,
    state,
    decision: ScheduleDecision,
    policy: SyncPolicy,
    now: datetime,
) -> ActiveSyncSession | None:
    """Check the scheduler's exact action without selecting a replacement."""
    if not enabled:
        raise SyncSourceDisabledError("Source is disabled.")
    if source_code not in {
        "nvd",
        "cisa_kev",
        "nginx_security",
        "ubuntu_oval_cve_resolute",
    }:
        raise SyncStaleDecisionError(
            "Scheduled execution is not supported for this source."
        )
    now = _normalize_utc(now, "clock.now()")
    try:
        session = (
            deserialize_active_sync_session(state["active_sync_session"])
            if state["active_sync_session"] is not None
            else None
        )
    except SyncSessionFormatError as error:
        raise SyncStateConsistencyError(
            "ActiveSyncSession cannot be used for scheduled execution."
        ) from error

    if session is None and state["cursor"] is not None:
        raise SyncStateConsistencyError(
            "A saved cursor requires a corresponding active session."
        )
    if state["cursor"] is not None and (
        not isinstance(state["cursor"], str) or not state["cursor"].strip()
    ):
        raise SyncStateConsistencyError("Saved cursor is malformed.")

    action = decision.action
    if action in {ScheduleAction.CONTINUE_SESSION, ScheduleAction.RETRY_PAGE}:
        if session is None or session.session_id != decision.session_id:
            raise SyncStaleDecisionError("Active session changed after scheduling.")
        if action is ScheduleAction.RETRY_PAGE:
            page_error = connection.execute(
                select(
                    SyncPageError.page_error_key,
                    SyncPageError.session_id,
                    SyncPageError.phase,
                    SyncPageError.window_index,
                    SyncPageError.next_retry_at,
                ).where(SyncPageError.source_id == source_id)
            ).mappings().one_or_none()
            if page_error is None or page_error["page_error_key"] != decision.page_error_key:
                raise SyncStaleDecisionError("Scheduled page error no longer exists.")
            if (
                page_error["session_id"],
                page_error["phase"],
                page_error["window_index"],
            ) != (session.session_id, session.phase, session.window_index):
                raise SyncStaleDecisionError("Scheduled page error was replaced.")
            retry_at = _parse_utc(page_error["next_retry_at"], "next_retry_at")
            if retry_at > now:
                raise SyncStaleDecisionError("Page retry is not due yet.")
            expected_key = make_page_error_key(
                session.session_id,
                session.phase,
                session.window_index,
                state["cursor"],
            )
            if page_error["page_error_key"] != expected_key:
                raise SyncStaleDecisionError(
                    "Page error fingerprint does not match the current cursor."
                )
        elif connection.execute(
            select(SyncPageError.id).where(SyncPageError.source_id == source_id)
        ).scalar_one_or_none() is not None:
            raise SyncStaleDecisionError(
                "A page retry appeared after the session was scheduled to continue."
            )
        return session

    if action not in {
        ScheduleAction.START_INITIAL,
        ScheduleAction.START_INCREMENTAL,
        ScheduleAction.START_RECONCILIATION,
        ScheduleAction.START_FULL_SNAPSHOT,
    }:
        raise SyncStaleDecisionError("Schedule action is not executable.")
    if session is not None:
        raise SyncStaleDecisionError("An active session already exists.")
    if state["cursor"] is not None:
        raise SyncStateConsistencyError(
            "A new session cannot start while a cursor is already saved."
        )

    if source_code in {"cisa_kev", "nginx_security", "ubuntu_oval_cve_resolute"}:
        source_label = _full_snapshot_source_label(source_code)
        interval_seconds = _full_snapshot_interval_seconds(policy.schedule, source_code)
        last_success_at = _parse_optional_utc(
            state["last_success_at"], "last_success_at"
        )
        if action is ScheduleAction.START_INITIAL:
            if last_success_at is not None:
                raise SyncStaleDecisionError(
                    "Initial {} snapshot is no longer applicable.".format(source_label)
                )
            return None
        if action is ScheduleAction.START_FULL_SNAPSHOT:
            if not _is_due(
                now,
                last_success_at,
                interval_seconds,
            ):
                raise SyncStaleDecisionError(
                    "{} full snapshot is not due yet.".format(source_label)
                )
            return None
        raise SyncStaleDecisionError(
            "Schedule action is not valid for the {} full snapshot lifecycle.".format(
                source_label
            )
        )

    watermark = state["data_watermark"]
    if action is ScheduleAction.START_INITIAL:
        if watermark is not None:
            raise SyncStaleDecisionError("Initial sync is no longer applicable.")
        return None
    if watermark is None:
        raise SyncStaleDecisionError("Data watermark is not available.")

    initial_at = _parse_optional_utc(
        state["last_initial_completed_at"], "last_initial_completed_at"
    )
    incremental_at = _parse_optional_utc(
        state["last_incremental_completed_at"], "last_incremental_completed_at"
    )
    reconciliation_at = _parse_optional_utc(
        state["last_reconciliation_completed_at"], "last_reconciliation_completed_at"
    )
    incremental_baseline = incremental_at or initial_at
    reconciliation_baseline = reconciliation_at or initial_at
    incremental_due = _is_due(
        now, incremental_baseline, policy.schedule.incremental_interval
    )
    reconciliation_due = _is_due(
        now, reconciliation_baseline, policy.schedule.reconciliation_interval
    )
    if action is ScheduleAction.START_INCREMENTAL and incremental_due:
        return None
    if (
        action is ScheduleAction.START_RECONCILIATION
        and reconciliation_due
        and not incremental_due
    ):
        return None
    raise SyncStaleDecisionError("Scheduled start action is no longer due.")


def _create_active_session(
    action: ScheduleAction,
    *,
    source_code: str,
    state,
    policy: SyncPolicy,
    now: datetime,
) -> ActiveSyncSession:
    """Build a fixed mode plan from the current scheduler checkpoint."""
    now = _normalize_utc(now, "clock.now()")
    max_window = timedelta(days=policy.window.max_window_days)
    common = {
        "version": SESSION_FORMAT_VERSION,
        "session_id": uuid4().hex,
        "window_index": 0,
        "created_at": now,
    }

    if source_code in {"cisa_kev", "nginx_security", "ubuntu_oval_cve_resolute"}:
        source_label = _full_snapshot_source_label(source_code)
        if action not in {
            ScheduleAction.START_INITIAL,
            ScheduleAction.START_FULL_SNAPSHOT,
        }:
            raise SyncStaleDecisionError(
                "Schedule action cannot create a {} snapshot.".format(source_label)
            )
        return ActiveSyncSession(
            **common,
            mode="full_snapshot",
            phase="full_snapshot",
            window_start=None,
            window_end=None,
        )

    if action is ScheduleAction.START_INITIAL:
        phase_end = now
        phase_start = NVD_HISTORY_START
        phase = "initial_history"
        values = {
            "mode": "initial",
            "phase": phase,
            "historical_start": phase_start,
            "history_upper_bound": phase_end,
        }
    elif action is ScheduleAction.START_INCREMENTAL:
        watermark = _parse_utc(state["data_watermark"], "data_watermark")
        overlap_days = policy.window.incremental_overlap_days
        phase_start = watermark - timedelta(days=overlap_days)
        phase_end = now
        phase = "incremental"
        values = {
            "mode": "incremental",
            "phase": phase,
            "incremental_start": phase_start,
            "target_watermark": phase_end,
            "incremental_overlap_days": overlap_days,
        }
    elif action is ScheduleAction.START_RECONCILIATION:
        phase_end = now
        previous_upper = _parse_optional_utc(
            state.get("last_reconciliation_upper_bound"),
            "last_reconciliation_upper_bound",
        )
        lookback_start = phase_end - timedelta(
            days=policy.window.reconciliation_lookback_days
        )
        if previous_upper is None:
            phase_start = lookback_start
        else:
            overlap_start = previous_upper - timedelta(
                days=policy.window.reconciliation_overlap_days
            )
            phase_start = min(overlap_start, lookback_start)
        phase = "reconciliation"
        values = {
            "mode": "reconciliation",
            "phase": phase,
            "reconciliation_start": phase_start,
            "reconciliation_upper_bound": phase_end,
            "reconciliation_overlap_days": (
                policy.window.reconciliation_overlap_days
            ),
        }
    else:
        raise SyncStaleDecisionError("Schedule action cannot create a session.")

    if phase_start >= phase_end:
        raise SyncStateConsistencyError(
            "The selected synchronization range is empty or reversed."
        )
    window_end = min(phase_start + max_window, phase_end)
    return ActiveSyncSession(
        **common,
        **values,
        window_start=phase_start,
        window_end=window_end,
    )


def _is_due(now: datetime, baseline: datetime | None, interval: int) -> bool:
    return baseline is not None and now >= baseline + timedelta(seconds=interval)


def _normalize_utc(value: datetime, name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise SyncConfigurationError("{} must return an aware datetime.".format(name))
    return value.astimezone(timezone.utc)


def _parse_optional_utc(value: str | None, field: str) -> datetime | None:
    return None if value is None else _parse_utc(value, field)


def _parse_utc(value: str, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise SyncStateConsistencyError("{} is missing or invalid.".format(field))
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as error:
        raise SyncStateConsistencyError("{} is not a valid timestamp.".format(field)) from error
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise SyncStateConsistencyError("{} must be an explicit UTC timestamp.".format(field))
    return parsed.astimezone(timezone.utc)


def _validate_start_arguments(source_code: str, max_pages: int) -> None:
    if not isinstance(source_code, str):
        raise SyncConfigurationError("source_code must be a string.")
    if not source_code.strip():
        raise SyncConfigurationError("source_code must not be empty.")
    if type(max_pages) is not int or max_pages < 1:
        raise SyncConfigurationError("max_pages must be a positive integer.")


def _format_utc_timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _parse_lease_expiry(value: str | None) -> datetime:
    if not isinstance(value, str) or not value:
        raise SyncStateConsistencyError("Lease expiry is missing or invalid.")
    timestamp = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError as error:
        raise SyncStateConsistencyError(
            "Lease expiry is not a valid timestamp."
        ) from error
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise SyncStateConsistencyError("Lease expiry must be an explicit UTC timestamp.")
    return parsed.astimezone(timezone.utc)
