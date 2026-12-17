"""Operator-facing recovery for scheduled Ubuntu OVAL page-error state.

Recovery is manual and operator-confirmed (docs/SYNC_ENGINE.md §9):

- ``inspect_recovery`` is read-only diagnostics: it projects the source,
  active session, page-error, run/lease and recent audit state, detects
  inconsistent or corrupt state without repairing it, and never exposes the
  raw cursor (only its SHA-256 fingerprint).
- ``retry_page`` clears ``needs_review`` so the next normal sync retries the
  exact same page; it preserves the session, cursor, page-error identity,
  committed records and historical runs. The retry itself is performed by the
  regular Scheduler/Engine path — recovery never invokes the engine.
- ``abandon_session`` gives up a failed session for good: it clears the
  active session, cursor and matching page-error state, finalizes an expired
  orphaned run exactly like the engine's lease-expiry handling, and never
  touches source records, revisions, correlations, claims, assessments,
  outbox entries, success timestamps or historical runs.

Every mutating action validates its preconditions inside one caller-owned
``BEGIN IMMEDIATE`` transaction and commits its state mutation together with
one durable append-only ``sync_recovery_audit`` event.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterator

from sqlalchemy import delete, insert, select, update
from sqlalchemy.engine import Connection, Engine

from security_agent.sources.models import (
    Source,
    SourceRun,
    SourceSyncState,
    SyncPageError,
    SyncRecoveryAudit,
)
from security_agent.sources.store import SourceNotFoundError
from security_agent.sync.clock import Clock
from security_agent.sync.page_errors import cursor_fingerprint, make_page_error_key
from security_agent.sync.policy import SyncPolicy
from security_agent.sync.scheduler import SyncScheduler
from security_agent.sync.scheduler_models import PageErrorState, SchedulerState
from security_agent.sync.session_state import (
    ActiveSyncSession,
    SyncSessionFormatError,
    deserialize_active_sync_session,
)


# The page-error lifecycle is implemented for scheduled Ubuntu OVAL sessions
# only; mutating recovery commands refuse every other source (docs/SYNC_ENGINE.md).
RECOVERY_MUTATION_SOURCE_CODE = "ubuntu_oval_cve_resolute"

RECOVERY_ACTIONS = frozenset({"retry", "abandon"})

MAX_OPERATOR_REASON_LENGTH = 512

# Stable finding codes reported by inspect_recovery (never repaired). The
# lease_pair_inconsistent and active_run_missing codes are defensive: the
# database's CHECK and composite FK constraints normally make them
# unreachable, but inspection fails closed on them regardless.
FINDING_SOURCE_SYNC_STATE_MISSING = "source_sync_state_missing"
FINDING_ACTIVE_SESSION_INVALID = "active_session_invalid"
FINDING_CURSOR_WITHOUT_SESSION = "cursor_without_session"
FINDING_PAGE_ERROR_WITHOUT_SESSION = "page_error_without_session"
FINDING_PAGE_ERROR_SESSION_MISMATCH = "page_error_session_mismatch"
FINDING_PAGE_ERROR_KEY_MISMATCH = "page_error_key_mismatch"
FINDING_PAGE_ERROR_ROW_INVALID = "page_error_row_invalid"
FINDING_NEEDS_REVIEW_WITHOUT_PAGE_ERROR = "needs_review_without_page_error"
FINDING_LEASE_PAIR_INCONSISTENT = "lease_pair_inconsistent"
FINDING_ACTIVE_RUN_MISSING = "active_run_missing"
FINDING_ACTIVE_RUN_NOT_RUNNING = "active_run_not_running"
FINDING_LEASE_EXPIRY_INVALID = "lease_expiry_invalid"


class RecoveryRefused(RuntimeError):
    """A confirmed recovery action was refused by a state precondition."""

    def __init__(self, reason_code: str, message: str) -> None:
        if not isinstance(reason_code, str) or not reason_code.strip():
            raise ValueError("reason_code must be non-empty text.")
        super().__init__(message)
        self.reason_code = reason_code


class RecoveryUnsupportedSourceError(RuntimeError):
    """The recovery lifecycle is not implemented for the requested source."""


@dataclass(frozen=True)
class RecoverySessionView:
    """Read-only projection of the active session for diagnostics."""

    session_id: str
    mode: str
    phase: str
    window_index: int
    created_at: str


@dataclass(frozen=True)
class RecoveryPageErrorView:
    """Read-only projection of the page-error lifecycle state."""

    page_error_key: str
    session_id: str
    phase: str
    window_index: int
    failure_count: int
    next_retry_at: str | None
    retry_due: bool | None
    last_error_code: str | None


@dataclass(frozen=True)
class RecoveryRunView:
    """Read-only projection of the active run and its lease."""

    run_id: int
    status: str | None
    lease_expires_at: str | None
    lease_expired: bool | None


@dataclass(frozen=True)
class RecoveryAuditEventView:
    """Read-only projection of one recent audit event."""

    id: int
    action: str
    created_at: str
    run_id: int
    operator_reason: str


@dataclass(frozen=True)
class RecoveryInspection:
    """Complete read-only recovery diagnostics for one source."""

    source_code: str
    source_name: str
    source_enabled: bool
    sync_status: str | None
    needs_review: bool | None
    last_attempt_at: str | None
    last_success_at: str | None
    consecutive_failures: int | None
    last_error_code: str | None
    cursor_set: bool | None
    cursor_fingerprint: str | None
    session: RecoverySessionView | None
    page_error: RecoveryPageErrorView | None
    active_run: RecoveryRunView | None
    latest_run_id: int | None
    next_action: str | None
    next_action_reason: str | None
    recent_audit_events: tuple[RecoveryAuditEventView, ...]
    findings: tuple[str, ...]


@dataclass(frozen=True)
class RecoveryActionResult:
    """Outcome of one committed recovery action, with its audit identity."""

    action: str
    audit_event_id: int
    source_code: str
    session_id: str
    phase: str
    window_index: int
    cursor_fingerprint: str
    failure_count: int
    run_id: int
    operator_reason: str
    created_at: str
    orphan_run_finalized: bool


@dataclass(frozen=True)
class _RecoveryContext:
    """Validated state a mutating recovery action operates on."""

    source_id: int
    session: ActiveSyncSession
    cursor: str | None
    page_error_key: str
    page_error_session_id: str
    page_error_phase: str
    page_error_window_index: int
    failure_count: int
    latest_run_id: int
    active_run_id: int | None
    consecutive_failures: int


def validate_operator_reason(reason: object) -> str:
    """Return the canonical single-line operator reason or raise ValueError."""
    if not isinstance(reason, str):
        raise ValueError("operator reason must be text.")
    normalized = reason.strip()
    if not normalized:
        raise ValueError("operator reason must not be empty.")
    if len(normalized) > MAX_OPERATOR_REASON_LENGTH:
        raise ValueError(
            "operator reason must be at most {} characters.".format(
                MAX_OPERATOR_REASON_LENGTH
            )
        )
    if any(char < " " or char == "\x7f" for char in normalized):
        raise ValueError(
            "operator reason must be single-line text without control characters."
        )
    return normalized


def inspect_recovery(
    engine: Engine,
    source_code: str,
    clock: Clock,
    *,
    policy: SyncPolicy | None = None,
) -> RecoveryInspection:
    """Project one source's recovery state without mutating anything.

    State problems are reported as findings, never repaired and never raised.
    The raw cursor is never exposed: only its fingerprint is computed. When a
    ``policy`` is supplied and the state is scheduler-ready, the inspection
    also previews the next Scheduler action.
    """
    if not isinstance(engine, Engine):
        raise TypeError("engine must be a SQLAlchemy Engine.")
    if not isinstance(source_code, str) or not source_code.strip():
        raise ValueError("source_code must be non-empty text.")
    now = _clock_now(clock)

    findings: list[str] = []
    with engine.connect() as connection:
        source_row = connection.execute(
            select(
                Source.id,
                Source.code,
                Source.name,
                Source.enabled,
            ).where(Source.code == source_code)
        ).mappings().one_or_none()
        if source_row is None:
            raise SourceNotFoundError("Unknown source code.")
        source_id = source_row["id"]

        state_row = connection.execute(
            select(
                SourceSyncState.status,
                SourceSyncState.last_attempt_at,
                SourceSyncState.last_success_at,
                SourceSyncState.data_watermark,
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.needs_review,
                SourceSyncState.last_error_code,
                SourceSyncState.consecutive_failures,
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
                SourceSyncState.last_initial_completed_at,
                SourceSyncState.last_incremental_completed_at,
                SourceSyncState.last_reconciliation_completed_at,
                SourceSyncState.last_reconciliation_upper_bound,
            ).where(SourceSyncState.source_id == source_id)
        ).mappings().one_or_none()

        page_error_rows = connection.execute(
            select(SyncPageError).where(SyncPageError.source_id == source_id)
        ).mappings().all()

        latest_run_id = connection.execute(
            select(SourceRun.id)
            .where(SourceRun.source_id == source_id)
            .order_by(SourceRun.started_at.desc(), SourceRun.id.desc())
            .limit(1)
        ).scalar_one_or_none()

        active_run_row = None
        if state_row is not None and state_row["active_run_id"] is not None:
            active_run_row = connection.execute(
                select(
                    SourceRun.id,
                    SourceRun.source_id,
                    SourceRun.status,
                ).where(SourceRun.id == state_row["active_run_id"])
            ).mappings().one_or_none()

        audit_rows = connection.execute(
            select(
                SyncRecoveryAudit.id,
                SyncRecoveryAudit.action,
                SyncRecoveryAudit.created_at,
                SyncRecoveryAudit.run_id,
                SyncRecoveryAudit.operator_reason,
            )
            .where(SyncRecoveryAudit.source_id == source_id)
            .order_by(SyncRecoveryAudit.id.desc())
            .limit(5)
        ).mappings().all()

    # -- sync state and session ------------------------------------------------
    sync_status = state_row["status"] if state_row is not None else None
    needs_review = bool(state_row["needs_review"]) if state_row is not None else None
    last_attempt_at = state_row["last_attempt_at"] if state_row is not None else None
    last_success_at = (
        state_row["last_success_at"] if state_row is not None else None
    )
    consecutive_failures = (
        state_row["consecutive_failures"] if state_row is not None else None
    )
    last_error_code = (
        state_row["last_error_code"] if state_row is not None else None
    )
    cursor = state_row["cursor"] if state_row is not None else None
    cursor_set = None if state_row is None else cursor is not None
    if state_row is None:
        findings.append(FINDING_SOURCE_SYNC_STATE_MISSING)

    session: ActiveSyncSession | None = None
    session_view: RecoverySessionView | None = None
    session_payload = state_row["active_sync_session"] if state_row is not None else None
    if session_payload is not None:
        try:
            session = deserialize_active_sync_session(session_payload)
        except SyncSessionFormatError:
            findings.append(FINDING_ACTIVE_SESSION_INVALID)
        if session is not None:
            session_view = RecoverySessionView(
                session_id=session.session_id,
                mode=session.mode,
                phase=session.phase,
                window_index=session.window_index,
                created_at=_format_utc_timestamp(session.created_at),
            )
    if state_row is not None and cursor is not None and session_payload is None:
        findings.append(FINDING_CURSOR_WITHOUT_SESSION)

    # -- page error ------------------------------------------------------------
    page_error_view: RecoveryPageErrorView | None = None
    if len(page_error_rows) > 1:
        # The unique constraint forbids this; report it instead of guessing.
        findings.append(FINDING_PAGE_ERROR_ROW_INVALID)
        page_error_row = None
    else:
        page_error_row = page_error_rows[0] if page_error_rows else None

    if page_error_row is not None:
        if session is None:
            findings.append(FINDING_PAGE_ERROR_WITHOUT_SESSION)
        elif (
            page_error_row["session_id"],
            page_error_row["phase"],
            page_error_row["window_index"],
        ) != (session.session_id, session.phase, session.window_index):
            findings.append(FINDING_PAGE_ERROR_SESSION_MISMATCH)
        else:
            try:
                expected_key = make_page_error_key(
                    session.session_id,
                    session.phase,
                    session.window_index,
                    cursor,
                )
            except (TypeError, ValueError):
                expected_key = None
            if expected_key is None or expected_key != page_error_row[
                "page_error_key"
            ]:
                findings.append(FINDING_PAGE_ERROR_KEY_MISMATCH)

        row_invalid = (
            not isinstance(page_error_row["failure_count"], int)
            or page_error_row["failure_count"] < 1
        )
        retry_due: bool | None = None
        try:
            retry_due = (
                _parse_utc_timestamp(
                    page_error_row["next_retry_at"],
                    "sync_page_errors.next_retry_at",
                )
                <= now
            )
        except ValueError:
            row_invalid = True
        if row_invalid:
            findings.append(FINDING_PAGE_ERROR_ROW_INVALID)

        page_error_view = RecoveryPageErrorView(
            page_error_key=page_error_row["page_error_key"],
            session_id=page_error_row["session_id"],
            phase=page_error_row["phase"],
            window_index=page_error_row["window_index"],
            failure_count=page_error_row["failure_count"],
            next_retry_at=page_error_row["next_retry_at"],
            retry_due=retry_due,
            last_error_code=page_error_row["last_error_code"],
        )

    if needs_review and page_error_row is None:
        findings.append(FINDING_NEEDS_REVIEW_WITHOUT_PAGE_ERROR)

    # -- active run and lease ---------------------------------------------------
    run_view: RecoveryRunView | None = None
    if state_row is not None:
        active_run_id = state_row["active_run_id"]
        lease_expires_at = state_row["lease_expires_at"]
        if (active_run_id is None) != (lease_expires_at is None):
            findings.append(FINDING_LEASE_PAIR_INCONSISTENT)
        if active_run_id is not None:
            if active_run_row is None or active_run_row["source_id"] != source_id:
                findings.append(FINDING_ACTIVE_RUN_MISSING)
            elif active_run_row["status"] != "running":
                findings.append(FINDING_ACTIVE_RUN_NOT_RUNNING)
            lease_expired: bool | None = None
            try:
                lease_expired = (
                    _parse_utc_timestamp(
                        lease_expires_at, "source_sync_state.lease_expires_at"
                    )
                    <= now
                )
            except ValueError:
                findings.append(FINDING_LEASE_EXPIRY_INVALID)
            run_view = RecoveryRunView(
                run_id=active_run_id,
                status=active_run_row["status"] if active_run_row else None,
                lease_expires_at=lease_expires_at,
                lease_expired=lease_expired,
            )

    # -- Scheduler preview -------------------------------------------------------
    next_action: str | None = None
    next_action_reason: str | None = None
    if policy is not None and state_row is not None:
        next_action, next_action_reason = _next_action_preview(
            source_id=source_id,
            source_code=source_code,
            source_enabled=bool(source_row["enabled"]),
            state_row=state_row,
            page_error_row=page_error_row,
            session=session,
            clock=clock,
            policy=policy,
        )

    recent_audit_events = tuple(
        RecoveryAuditEventView(
            id=row["id"],
            action=row["action"],
            created_at=row["created_at"],
            run_id=row["run_id"],
            operator_reason=row["operator_reason"],
        )
        for row in audit_rows
    )

    return RecoveryInspection(
        source_code=source_code,
        source_name=source_row["name"],
        source_enabled=bool(source_row["enabled"]),
        sync_status=sync_status,
        needs_review=needs_review,
        last_attempt_at=last_attempt_at,
        last_success_at=last_success_at,
        consecutive_failures=consecutive_failures,
        last_error_code=last_error_code,
        cursor_set=cursor_set,
        cursor_fingerprint=(
            cursor_fingerprint(cursor) if cursor is not None else None
        ),
        session=session_view,
        page_error=page_error_view,
        active_run=run_view,
        latest_run_id=latest_run_id,
        next_action=next_action,
        next_action_reason=next_action_reason,
        recent_audit_events=recent_audit_events,
        findings=tuple(findings),
    )


def retry_page(
    engine: Engine,
    source_code: str,
    *,
    operator_reason: str,
    clock: Clock,
) -> RecoveryActionResult:
    """Clear ``needs_review`` so the next normal sync retries the same page.

    State-only: the session, cursor, page-error row, committed records and
    historical runs are preserved untouched. The actual page retry runs
    through the regular Scheduler/Engine path (RETRY_PAGE) on the next sync;
    this function never fetches or persists a page itself. The state mutation
    and the audit event commit in one transaction.
    """
    require_mutation_source(source_code)
    reason = validate_operator_reason(operator_reason)
    now = _clock_now(clock)

    with _begin_immediate(engine) as connection:
        context = _validate_recovery_state(
            connection, source_code, now=now, require_enabled=True
        )
        now_text = _format_utc_timestamp(now)

        state = SourceSyncState.__table__
        updated = connection.execute(
            update(state)
            .where(state.c.source_id == context.source_id)
            .where(state.c.needs_review.is_(True))
            .values(needs_review=False, updated_at=now_text)
        )
        if updated.rowcount != 1:
            raise RecoveryRefused(
                "state_changed_during_recovery",
                "SourceSyncState changed before needs_review was cleared.",
            )

        audit_event_id = _insert_audit_event(
            connection,
            action="retry",
            context=context,
            reason=reason,
            created_at=now_text,
        )

    return RecoveryActionResult(
        action="retry",
        audit_event_id=audit_event_id,
        source_code=source_code,
        session_id=context.session.session_id,
        phase=context.session.phase,
        window_index=context.session.window_index,
        cursor_fingerprint=cursor_fingerprint(context.cursor),
        failure_count=context.failure_count,
        run_id=context.latest_run_id,
        operator_reason=reason,
        created_at=now_text,
        orphan_run_finalized=False,
    )


def abandon_session(
    engine: Engine,
    source_code: str,
    *,
    operator_reason: str,
    clock: Clock,
) -> RecoveryActionResult:
    """Abandon a failed session after explicit operator confirmation.

    Clears the active session, cursor and matching page-error state and
    ``needs_review``. An expired orphaned run is finalized exactly like the
    engine's lease-expiry handling (``RUN_INTERRUPTED``, one counted failure);
    an unexpired lease is refused. Source records, revisions, correlations,
    claims, assessments, Outbox entries, success timestamps and historical
    runs are never deleted, the source is not enabled, no new sync is started
    and an incomplete snapshot is never marked successful. The state mutation
    and the audit event commit in one transaction.
    """
    require_mutation_source(source_code)
    reason = validate_operator_reason(operator_reason)
    now = _clock_now(clock)

    with _begin_immediate(engine) as connection:
        context = _validate_recovery_state(
            connection, source_code, now=now, require_enabled=False
        )
        now_text = _format_utc_timestamp(now)

        run = SourceRun.__table__
        state = SourceSyncState.__table__
        errors = SyncPageError.__table__

        state_values = {
            "needs_review": False,
            "active_sync_session": None,
            "cursor": None,
            "updated_at": now_text,
        }
        orphan_run_finalized = False
        if context.active_run_id is not None:
            # Expired orphaned run: close it exactly like the engine's
            # lease-expiry handling before clearing the lease owner pair.
            finalized = connection.execute(
                update(run)
                .where(run.c.id == context.active_run_id)
                .where(run.c.source_id == context.source_id)
                .where(run.c.status == "running")
                .values(status="failed", finished_at=now_text, error_code="RUN_INTERRUPTED")
            )
            if finalized.rowcount != 1:
                raise RecoveryRefused(
                    "orphan_run_changed",
                    "The expired orphaned run changed before it could be finalized.",
                )
            state_values["active_run_id"] = None
            state_values["lease_expires_at"] = None
            state_values["consecutive_failures"] = context.consecutive_failures + 1
            state_values["last_error_code"] = "RUN_INTERRUPTED"
            orphan_run_finalized = True

        updated = connection.execute(
            update(state)
            .where(state.c.source_id == context.source_id)
            .where(state.c.needs_review.is_(True))
            .values(**state_values)
        )
        if updated.rowcount != 1:
            raise RecoveryRefused(
                "state_changed_during_recovery",
                "SourceSyncState changed before the session was abandoned.",
            )

        deleted = connection.execute(
            errors.delete()
            .where(errors.c.source_id == context.source_id)
            .where(errors.c.page_error_key == context.page_error_key)
            .where(errors.c.session_id == context.page_error_session_id)
            .where(errors.c.phase == context.page_error_phase)
            .where(errors.c.window_index == context.page_error_window_index)
        )
        if deleted.rowcount != 1:
            raise RecoveryRefused(
                "page_error_changed",
                "The matching page-error row changed before it could be removed.",
            )

        audit_event_id = _insert_audit_event(
            connection,
            action="abandon",
            context=context,
            reason=reason,
            created_at=now_text,
        )

    return RecoveryActionResult(
        action="abandon",
        audit_event_id=audit_event_id,
        source_code=source_code,
        session_id=context.session.session_id,
        phase=context.session.phase,
        window_index=context.session.window_index,
        cursor_fingerprint=cursor_fingerprint(context.cursor),
        failure_count=context.failure_count,
        run_id=context.latest_run_id,
        operator_reason=reason,
        created_at=now_text,
        orphan_run_finalized=orphan_run_finalized,
    )


# -- internals -------------------------------------------------------------------


def require_mutation_source(source_code: str) -> None:
    if not isinstance(source_code, str) or not source_code.strip():
        raise ValueError("source_code must be non-empty text.")
    if source_code != RECOVERY_MUTATION_SOURCE_CODE:
        raise RecoveryUnsupportedSourceError(
            "The recovery lifecycle is not implemented for source {!r}; only "
            "{} supports confirmed recovery actions.".format(
                source_code, RECOVERY_MUTATION_SOURCE_CODE
            )
        )


def _validate_recovery_state(
    connection: Connection,
    source_code: str,
    *,
    now: datetime,
    require_enabled: bool,
) -> _RecoveryContext:
    """Validate every precondition a recovery action requires, in-transaction."""
    source = Source.__table__
    state = SourceSyncState.__table__
    run = SourceRun.__table__
    errors = SyncPageError.__table__

    source_row = connection.execute(
        select(source.c.id, source.c.code, source.c.enabled).where(
            source.c.code == source_code
        )
    ).mappings().one_or_none()
    if source_row is None:
        raise SourceNotFoundError("Unknown source code.")
    source_id = source_row["id"]
    if require_enabled and not source_row["enabled"]:
        raise RecoveryRefused(
            "source_disabled",
            "Source {} is disabled; enable it before retrying.".format(source_code),
        )

    state_row = connection.execute(
        select(
            state.c.needs_review,
            state.c.cursor,
            state.c.active_sync_session,
            state.c.active_run_id,
            state.c.lease_expires_at,
            state.c.consecutive_failures,
        ).where(state.c.source_id == source_id)
    ).mappings().one_or_none()
    if state_row is None:
        raise RecoveryRefused(
            "source_sync_state_missing",
            "Source {} has no SourceSyncState row; check that migrations were "
            "applied.".format(source_code),
        )

    if not state_row["needs_review"]:
        raise RecoveryRefused(
            "needs_review_not_set",
            "Source {} is not in needs_review; recovery retry and abandon apply "
            "only to a page blocked for operator review.".format(source_code),
        )

    active_run_id = state_row["active_run_id"]
    lease_expires_at = state_row["lease_expires_at"]
    if (active_run_id is None) != (lease_expires_at is None):
        raise RecoveryRefused(
            "lease_pair_inconsistent",
            "Lease owner and expiry must either both be set or both be empty.",
        )

    if active_run_id is not None:
        try:
            expiry = _parse_utc_timestamp(
                lease_expires_at, "source_sync_state.lease_expires_at"
            )
        except ValueError as error:
            raise RecoveryRefused("lease_expiry_invalid", str(error)) from error
        if expiry > now:
            raise RecoveryRefused(
                "lease_not_expired",
                "Source {} has an unexpired lease (run {}); wait for the run to "
                "finish or its lease to expire.".format(source_code, active_run_id),
            )
        old_run = connection.execute(
            select(run.c.id, run.c.source_id, run.c.status).where(
                run.c.id == active_run_id
            )
        ).mappings().one_or_none()
        if old_run is None or old_run["source_id"] != source_id:
            raise RecoveryRefused(
                "active_run_missing",
                "Active SourceRun is missing or belongs to another source.",
            )
        if old_run["status"] != "running":
            raise RecoveryRefused(
                "active_run_not_running",
                "Active SourceRun is not running.",
            )

    session_payload = state_row["active_sync_session"]
    if session_payload is None:
        raise RecoveryRefused(
            "active_session_missing",
            "Source {} has no active session to recover.".format(source_code),
        )
    try:
        session = deserialize_active_sync_session(session_payload)
    except SyncSessionFormatError as error:
        raise RecoveryRefused(
            "active_session_invalid",
            "The active session cannot be used for recovery: {}".format(error),
        ) from error

    cursor = state_row["cursor"]
    if cursor is not None and (not isinstance(cursor, str) or not cursor.strip()):
        raise RecoveryRefused(
            "saved_cursor_malformed", "Saved cursor is malformed."
        )

    page_error = connection.execute(
        select(
            errors.c.page_error_key,
            errors.c.session_id,
            errors.c.phase,
            errors.c.window_index,
            errors.c.failure_count,
        ).where(errors.c.source_id == source_id)
    ).mappings().one_or_none()
    if page_error is None:
        raise RecoveryRefused(
            "page_error_missing",
            "No page-error row exists for source {}; the failed page cannot be "
            "matched.".format(source_code),
        )
    if (
        page_error["session_id"],
        page_error["phase"],
        page_error["window_index"],
    ) != (session.session_id, session.phase, session.window_index):
        raise RecoveryRefused(
            "page_error_session_mismatch",
            "The page error belongs to a different session, phase or window.",
        )
    try:
        expected_key = make_page_error_key(
            session.session_id, session.phase, session.window_index, cursor
        )
    except (TypeError, ValueError) as error:
        raise RecoveryRefused(
            "saved_cursor_malformed", "Saved cursor is malformed."
        ) from error
    if expected_key != page_error["page_error_key"]:
        raise RecoveryRefused(
            "page_error_key_mismatch",
            "The page-error fingerprint does not match the saved cursor.",
        )

    latest_run_id = connection.execute(
        select(run.c.id)
        .where(run.c.source_id == source_id)
        .order_by(run.c.started_at.desc(), run.c.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    if latest_run_id is None:
        raise RecoveryRefused(
            "source_run_missing",
            "No SourceRun exists for source {}; the audit event requires a run "
            "identity.".format(source_code),
        )

    return _RecoveryContext(
        source_id=source_id,
        session=session,
        cursor=cursor,
        page_error_key=page_error["page_error_key"],
        page_error_session_id=page_error["session_id"],
        page_error_phase=page_error["phase"],
        page_error_window_index=page_error["window_index"],
        failure_count=page_error["failure_count"],
        latest_run_id=latest_run_id,
        active_run_id=active_run_id,
        consecutive_failures=state_row["consecutive_failures"],
    )


def _insert_audit_event(
    connection: Connection,
    *,
    action: str,
    context: _RecoveryContext,
    reason: str,
    created_at: str,
) -> int:
    audit = SyncRecoveryAudit.__table__
    return connection.execute(
        insert(audit)
        .values(
            source_id=context.source_id,
            action=action,
            session_id=context.session.session_id,
            phase=context.session.phase,
            window_index=context.session.window_index,
            cursor_fingerprint=cursor_fingerprint(context.cursor),
            failure_count=context.failure_count,
            run_id=context.latest_run_id,
            operator_reason=reason,
            created_at=created_at,
        )
        .returning(audit.c.id)
    ).scalar_one()


def _next_action_preview(
    *,
    source_id: int,
    source_code: str,
    source_enabled: bool,
    state_row,
    page_error_row,
    session: ActiveSyncSession | None,
    clock: Clock,
    policy: SyncPolicy,
) -> tuple[str | None, str | None]:
    """Return the Scheduler's action for the read state, or (None, None).

    The preview is skipped whenever the persisted state cannot be projected
    into a valid SchedulerState (inconsistent or corrupt values).
    """
    try:
        data_watermark = _parse_optional_utc(state_row["data_watermark"])
        last_success_at = _parse_optional_utc(state_row["last_success_at"])
        last_initial_completed_at = _parse_optional_utc(
            state_row["last_initial_completed_at"]
        )
        last_incremental_completed_at = _parse_optional_utc(
            state_row["last_incremental_completed_at"]
        )
        last_reconciliation_completed_at = _parse_optional_utc(
            state_row["last_reconciliation_completed_at"]
        )
        last_reconciliation_upper_bound = _parse_optional_utc(
            state_row["last_reconciliation_upper_bound"]
        )
    except ValueError:
        return None, None

    if state_row["cursor"] is not None and session is None:
        return None, None

    page_error: PageErrorState | None = None
    if page_error_row is not None:
        if session is None:
            return None, None
        try:
            page_error = PageErrorState(
                page_error_key=page_error_row["page_error_key"],
                failure_count=page_error_row["failure_count"],
                next_retry_at=_parse_utc_timestamp(
                    page_error_row["next_retry_at"],
                    "sync_page_errors.next_retry_at",
                ),
            )
        except (TypeError, ValueError):
            return None, None

    try:
        scheduler_state = SchedulerState(
            source_id=source_id,
            source_code=source_code,
            source_enabled=source_enabled,
            needs_review=bool(state_row["needs_review"]),
            page_error=page_error,
            data_watermark=data_watermark,
            last_success_at=last_success_at,
            last_initial_completed_at=last_initial_completed_at,
            last_incremental_completed_at=last_incremental_completed_at,
            last_reconciliation_completed_at=last_reconciliation_completed_at,
            last_reconciliation_upper_bound=last_reconciliation_upper_bound,
            active_sync_session=session,
        )
    except (TypeError, ValueError):
        return None, None

    decision = SyncScheduler(policy, clock).schedule([scheduler_state])[0]
    return decision.action.value, decision.reason


def _parse_optional_utc(value: object) -> datetime | None:
    if value is None:
        return None
    return _parse_utc_timestamp(value, "timestamp")


def _parse_utc_timestamp(value: object, field_name: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError("{} is missing or invalid.".format(field_name))
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except (OverflowError, ValueError) as error:
        raise ValueError(
            "{} is not a valid ISO 8601 timestamp.".format(field_name)
        ) from error
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError("{} must be an explicit UTC timestamp.".format(field_name))
    try:
        return parsed.astimezone(timezone.utc)
    except (OverflowError, ValueError) as error:
        raise ValueError(
            "{} is outside the supported range.".format(field_name)
        ) from error


def _clock_now(clock: Clock) -> datetime:
    if not callable(getattr(clock, "now", None)):
        raise ValueError("clock must provide now().")
    now = clock.now()
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("clock.now() must return an aware datetime.")
    return now.astimezone(timezone.utc)


def _format_utc_timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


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


__all__ = [
    "MAX_OPERATOR_REASON_LENGTH",
    "RECOVERY_ACTIONS",
    "RECOVERY_MUTATION_SOURCE_CODE",
    "RecoveryActionResult",
    "RecoveryAuditEventView",
    "RecoveryInspection",
    "RecoveryPageErrorView",
    "RecoveryRefused",
    "RecoveryRunView",
    "RecoverySessionView",
    "RecoveryUnsupportedSourceError",
    "abandon_session",
    "inspect_recovery",
    "require_mutation_source",
    "retry_page",
    "validate_operator_reason",
]
