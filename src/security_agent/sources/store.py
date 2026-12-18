"""Read and update Source Registry metadata without running collectors."""

from typing import Any

from sqlalchemy import select, update
from sqlalchemy.engine import Engine

from security_agent.inventory.models import utc_timestamp
from security_agent.sources.models import Source, SourceRun, SourceSyncState


class SourceNotFoundError(ValueError):
    """Raised when a source code is not registered."""


def list_sources(engine: Engine) -> list[dict[str, Any]]:
    source = Source.__table__
    state = SourceSyncState.__table__
    statement = (
        _source_state_columns(source, state)
        .order_by(source.c.code)
    )
    with engine.connect() as connection:
        rows = connection.execute(statement).mappings().all()
    return [_source_with_state(row) for row in rows]


def get_source(engine: Engine, source_code: str) -> dict[str, Any]:
    source = Source.__table__
    state = SourceSyncState.__table__
    statement = (
        _source_state_columns(source, state).where(source.c.code == source_code)
    )
    with engine.connect() as connection:
        row = connection.execute(statement).mappings().first()
    if row is None:
        raise SourceNotFoundError("Unknown source code.")
    return _source_with_state(row)


def set_source_enabled(engine: Engine, source_code: str, enabled: bool) -> bool:
    with engine.begin() as connection:
        result = connection.execute(
            update(Source)
            .where(Source.code == source_code)
            .where(Source.enabled.is_not(enabled))
            .values(enabled=enabled, updated_at=utc_timestamp())
        )
        if result.rowcount == 0:
            exists = connection.execute(
                select(Source.id).where(Source.code == source_code)
            ).scalar_one_or_none()
            if exists is None:
                raise SourceNotFoundError("Unknown source code.")
            return False
        return True


def get_status(engine: Engine, source_code: str | None = None) -> list[dict[str, Any]]:
    source = Source.__table__
    state = SourceSyncState.__table__
    statement = (
        select(
            source.c.code,
            source.c.name,
            source.c.enabled,
            state.c.status,
            state.c.last_attempt_at,
            state.c.last_success_at,
            state.c.cursor,
            state.c.last_error_code,
            state.c.consecutive_failures,
            state.c.updated_at.label("sync_updated_at"),
        )
        .join(state, state.c.source_id == source.c.id)
        .order_by(source.c.code)
    )
    if source_code is not None:
        statement = statement.where(source.c.code == source_code)
    with engine.connect() as connection:
        rows = connection.execute(statement).mappings().all()
    if source_code is not None and not rows:
        raise SourceNotFoundError("Unknown source code.")
    return [
        {
            "code": row["code"],
            "name": row["name"],
            "enabled": row["enabled"],
            "status": row["status"],
            "last_attempt_at": row["last_attempt_at"],
            "last_success_at": row["last_success_at"],
            "cursor_set": row["cursor"] is not None,
            "last_error_code": row["last_error_code"],
            "consecutive_failures": row["consecutive_failures"],
            "updated_at": row["sync_updated_at"],
        }
        for row in rows
    ]


def get_history(
    engine: Engine, source_code: str | None = None, limit: int = 20
) -> list[dict[str, Any]]:
    if limit < 1:
        raise ValueError("History limit must be positive.")
    run = SourceRun.__table__
    source = Source.__table__
    statement = (
        select(
            run.c.id,
            source.c.code.label("source_code"),
            run.c.started_at,
            run.c.finished_at,
            run.c.status,
            run.c.records_received,
            run.c.records_processed,
            run.c.records_created,
            run.c.records_updated,
            run.c.error_code,
            run.c.diagnostic_context,
        )
        .join(source, source.c.id == run.c.source_id)
        .order_by(run.c.started_at.desc(), run.c.id.desc())
        .limit(limit)
    )
    if source_code is not None:
        if not _source_exists(engine, source_code):
            raise SourceNotFoundError("Unknown source code.")
        statement = statement.where(source.c.code == source_code)
    with engine.connect() as connection:
        rows = connection.execute(statement).mappings().all()
    return [
        {
            "id": row["id"],
            "source_code": row["source_code"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "status": row["status"],
            "records_received": row["records_received"],
            "records_processed": row["records_processed"],
            "records_created": row["records_created"],
            "records_updated": row["records_updated"],
            "error_code": row["error_code"],
            "diagnostic_context": row["diagnostic_context"],
        }
        for row in rows
    ]


def get_source_run(engine: Engine, run_id: int) -> dict[str, Any] | None:
    run = SourceRun.__table__
    statement = select(
        run.c.id,
        run.c.source_id,
        run.c.status,
        run.c.records_received,
        run.c.records_processed,
        run.c.records_created,
        run.c.records_updated,
    ).where(run.c.id == run_id)
    with engine.connect() as connection:
        row = connection.execute(statement).mappings().one_or_none()
    if row is None:
        return None
    return {
        "id": row["id"],
        "source_id": row["source_id"],
        "status": row["status"],
        "records_received": row["records_received"],
        "records_processed": row["records_processed"],
        "records_created": row["records_created"],
        "records_updated": row["records_updated"],
    }


def _source_exists(engine: Engine, source_code: str) -> bool:
    with engine.connect() as connection:
        return (
            connection.execute(
                select(Source.id).where(Source.code == source_code)
            ).scalar_one_or_none()
            is not None
        )


def _source_state_columns(source, state):
    return (
        select(
            source.c.id,
            source.c.code,
            source.c.name,
            source.c.source_type,
            source.c.provider,
            source.c.reference_url,
            source.c.enabled,
            source.c.created_at,
            source.c.updated_at.label("source_updated_at"),
            state.c.status,
            state.c.last_attempt_at,
            state.c.last_success_at,
            state.c.cursor,
            state.c.last_error_code,
            state.c.consecutive_failures,
            state.c.updated_at.label("sync_updated_at"),
        )
        .join(state, state.c.source_id == source.c.id)
    )


def _source_with_state(row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "code": row["code"],
        "name": row["name"],
        "source_type": row["source_type"],
        "provider": row["provider"],
        "reference_url": row["reference_url"],
        "enabled": row["enabled"],
        "created_at": row["created_at"],
        "updated_at": row["source_updated_at"],
        "status": row["status"],
        "last_attempt_at": row["last_attempt_at"],
        "last_success_at": row["last_success_at"],
        "cursor_set": row["cursor"] is not None,
        "last_error_code": row["last_error_code"],
        "consecutive_failures": row["consecutive_failures"],
        "sync_updated_at": row["sync_updated_at"],
    }
