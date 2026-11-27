"""Read SQLite source state and project it into Scheduler DTOs."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.engine import Engine

from security_agent.sources.models import Source, SourceSyncState, SyncPageError
from security_agent.sync.errors import SyncStateConsistencyError
from security_agent.sync.scheduler import SchedulerRepository
from security_agent.sync.scheduler_models import PageErrorState, SchedulerState
from security_agent.sync.session_state import (
    ActiveSyncSession,
    SyncSessionFormatError,
    deserialize_active_sync_session,
)


_STATE_SELECT = (
    select(
        Source.id.label("source_id"),
        Source.code.label("source_code"),
        Source.enabled.label("source_enabled"),
        SourceSyncState.source_id.label("sync_state_source_id"),
        SourceSyncState.needs_review.label("needs_review"),
        SourceSyncState.data_watermark.label("data_watermark"),
        SourceSyncState.last_success_at.label("last_success_at"),
        SourceSyncState.last_initial_completed_at.label("last_initial_completed_at"),
        SourceSyncState.last_incremental_completed_at.label(
            "last_incremental_completed_at"
        ),
        SourceSyncState.last_reconciliation_completed_at.label(
            "last_reconciliation_completed_at"
        ),
        SourceSyncState.last_reconciliation_upper_bound.label(
            "last_reconciliation_upper_bound"
        ),
        SourceSyncState.active_sync_session.label("active_sync_session"),
        SyncPageError.id.label("page_error_id"),
        SyncPageError.page_error_key.label("page_error_key"),
        SyncPageError.session_id.label("page_error_session_id"),
        SyncPageError.phase.label("page_error_phase"),
        SyncPageError.window_index.label("page_error_window_index"),
        SyncPageError.failure_count.label("page_error_failure_count"),
        SyncPageError.next_retry_at.label("page_error_next_retry_at"),
    )
    .select_from(Source)
    .outerjoin(SourceSyncState, SourceSyncState.source_id == Source.id)
    .outerjoin(SyncPageError, SyncPageError.source_id == SourceSyncState.source_id)
    .order_by(Source.id.asc())
)


class SqliteSchedulerRepository(SchedulerRepository):
    """Read each registered source and its scheduler state in one SQL query."""

    def __init__(self, engine: Engine) -> None:
        if not isinstance(engine, Engine):
            raise TypeError("engine must be a SQLAlchemy Engine.")
        self._engine = engine

    def list_states(self) -> list[SchedulerState]:
        """Return an ordered, read-only snapshot of all registered sources."""
        with self._engine.connect() as connection:
            rows = connection.execute(_STATE_SELECT).mappings().all()
        return [self._scheduler_state_from_row(row) for row in rows]

    def get_state(self, source_code: str) -> SchedulerState | None:
        """Return the read-only scheduler state for one registered source."""
        with self._engine.connect() as connection:
            row = (
                connection.execute(
                    _STATE_SELECT.where(Source.code == source_code)
                )
                .mappings()
                .first()
            )
        if row is None:
            return None
        return self._scheduler_state_from_row(row)

    def _scheduler_state_from_row(self, row) -> SchedulerState:
        source_id = row["source_id"]
        source_code = row["source_code"]
        if row["sync_state_source_id"] is None:
            raise SyncStateConsistencyError(
                "SourceSyncState is missing for source_id={} code={!r}. "
                "Scheduler state was not created automatically.".format(
                    source_id, source_code
                )
            )

        session = self._load_session(
            row["active_sync_session"],
            source_id=source_id,
            source_code=source_code,
        )
        page_error = self._load_page_error(
            row,
            session,
            source_id=source_id,
            source_code=source_code,
        )

        try:
            return SchedulerState(
                source_id=source_id,
                source_code=source_code,
                source_enabled=row["source_enabled"],
                needs_review=row["needs_review"],
                page_error=page_error,
                data_watermark=_parse_utc_timestamp(
                    row["data_watermark"],
                    "data_watermark",
                    source_id=source_id,
                    source_code=source_code,
                ),
                last_success_at=_parse_utc_timestamp(
                    row["last_success_at"],
                    "last_success_at",
                    source_id=source_id,
                    source_code=source_code,
                ),
                last_initial_completed_at=_parse_utc_timestamp(
                    row["last_initial_completed_at"],
                    "last_initial_completed_at",
                    source_id=source_id,
                    source_code=source_code,
                ),
                last_incremental_completed_at=_parse_utc_timestamp(
                    row["last_incremental_completed_at"],
                    "last_incremental_completed_at",
                    source_id=source_id,
                    source_code=source_code,
                ),
                last_reconciliation_completed_at=_parse_utc_timestamp(
                    row["last_reconciliation_completed_at"],
                    "last_reconciliation_completed_at",
                    source_id=source_id,
                    source_code=source_code,
                ),
                last_reconciliation_upper_bound=_parse_utc_timestamp(
                    row["last_reconciliation_upper_bound"],
                    "last_reconciliation_upper_bound",
                    source_id=source_id,
                    source_code=source_code,
                ),
                active_sync_session=session,
            )
        except (TypeError, ValueError) as error:
            raise SyncStateConsistencyError(
                "Scheduler state is inconsistent for source_id={} code={!r}: {}".format(
                    source_id, source_code, error
                )
            ) from error

    @staticmethod
    def _load_session(
        payload: str | None, *, source_id: int, source_code: str
    ) -> ActiveSyncSession | None:
        if payload is None:
            return None
        try:
            return deserialize_active_sync_session(payload)
        except SyncSessionFormatError as error:
            raise SyncStateConsistencyError(
                "ActiveSyncSession is invalid for source_id={} code={!r}: {}".format(
                    source_id, source_code, error
                )
            ) from error

    @staticmethod
    def _load_page_error(
        row,
        session: ActiveSyncSession | None,
        *,
        source_id: int,
        source_code: str,
    ) -> PageErrorState | None:
        if row["page_error_id"] is None:
            return None
        if session is None:
            raise SyncStateConsistencyError(
                "Page error exists without an active session for source_id={} "
                "code={!r}.".format(source_id, source_code)
            )

        page_identity = (
            row["page_error_session_id"],
            row["page_error_phase"],
            row["page_error_window_index"],
        )
        session_identity = (session.session_id, session.phase, session.window_index)
        if page_identity != session_identity:
            raise SyncStateConsistencyError(
                "Page error does not match the active session for source_id={} "
                "code={!r}.".format(source_id, source_code)
            )

        retry_at = _parse_utc_timestamp(
            row["page_error_next_retry_at"],
            "sync_page_errors.next_retry_at",
            source_id=source_id,
            source_code=source_code,
        )
        if retry_at is None:
            raise SyncStateConsistencyError(
                "Page retry timestamp is missing for source_id={} code={!r}.".format(
                    source_id, source_code
                )
            )
        try:
            return PageErrorState(
                page_error_key=row["page_error_key"],
                failure_count=row["page_error_failure_count"],
                next_retry_at=retry_at,
            )
        except (TypeError, ValueError) as error:
            raise SyncStateConsistencyError(
                "Page error is invalid for source_id={} code={!r}: {}".format(
                    source_id, source_code, error
                )
            ) from error


def _parse_utc_timestamp(
    value: str | None,
    field_name: str,
    *,
    source_id: int,
    source_code: str,
) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise SyncStateConsistencyError(
            "{} is invalid for source_id={} code={!r}.".format(
                field_name, source_id, source_code
            )
        )

    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
        offset = parsed.utcoffset()
    except (OverflowError, ValueError) as error:
        raise SyncStateConsistencyError(
            "{} is not a valid ISO 8601 timestamp for source_id={} code={!r}.".format(
                field_name, source_id, source_code
            )
        ) from error
    if parsed.tzinfo is None or offset is None or offset != timedelta(0):
        raise SyncStateConsistencyError(
            "{} must be an explicit UTC timestamp for source_id={} code={!r}.".format(
                field_name, source_id, source_code
            )
        )
    try:
        return parsed.astimezone(timezone.utc)
    except (OverflowError, ValueError) as error:
        raise SyncStateConsistencyError(
            "{} is outside the supported range for source_id={} code={!r}.".format(
                field_name, source_id, source_code
            )
        ) from error


__all__ = ["SqliteSchedulerRepository"]
