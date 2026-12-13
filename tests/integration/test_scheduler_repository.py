import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import event, select, text

from security_agent.db import create_sqlite_engine
from security_agent.sources.models import Source, SourceSyncState, SyncPageError
from security_agent.sync.errors import SyncStateConsistencyError
from security_agent.sync.scheduler_models import PageErrorState
from security_agent.sync.scheduler_repository import SqliteSchedulerRepository
from security_agent.sync.session_state import (
    ActiveSyncSession,
    SESSION_FORMAT_VERSION,
    serialize_active_sync_session,
)


NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)


def _active_session(**overrides):
    values = {
        "version": SESSION_FORMAT_VERSION,
        "session_id": "session-1",
        "mode": "initial",
        "phase": "initial_history",
        "window_index": 0,
        "window_start": NOW - timedelta(days=30),
        "window_end": NOW - timedelta(days=1),
        "created_at": NOW - timedelta(days=30),
        "historical_start": NOW - timedelta(days=30),
        "history_upper_bound": NOW - timedelta(days=1),
    }
    values.update(overrides)
    return ActiveSyncSession(**values)


def _nvd_source_id(connection):
    return connection.execute(
        select(Source.id).where(Source.code == "nvd")
    ).scalar_one()


def _source_ids(engine):
    with engine.connect() as connection:
        return connection.execute(select(Source.id).order_by(Source.id)).scalars().all()


def _nvd_state(repository):
    state = repository.get_state("nvd")
    assert state is not None
    return state


def test_repository_get_state_returns_registered_source(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        state = _nvd_state(SqliteSchedulerRepository(engine))

        assert state.source_code == "nvd"
        with engine.connect() as connection:
            assert state.source_id == _nvd_source_id(connection)
        assert state.active_sync_session is None
        assert state.page_error is None
    finally:
        engine.dispose()


def test_repository_get_state_returns_none_for_unregistered_source(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        assert SqliteSchedulerRepository(engine).get_state("missing-source") is None
    finally:
        engine.dispose()


def test_repository_get_state_fails_when_registered_source_state_is_missing(
    inventory_database,
):
    engine = create_sqlite_engine(inventory_database)
    try:
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            connection.execute(
                text("DELETE FROM source_sync_state WHERE source_id = :source_id"),
                {"source_id": source_id},
            )

        with pytest.raises(
            SyncStateConsistencyError,
            match="SourceSyncState is missing.*code='nvd'",
        ):
            SqliteSchedulerRepository(engine).get_state("nvd")
    finally:
        engine.dispose()


def test_repository_get_state_maps_active_session(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        session = _active_session()
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            connection.execute(
                text(
                    "UPDATE source_sync_state SET active_sync_session = :session "
                    "WHERE source_id = :source_id"
                ),
                {
                    "session": serialize_active_sync_session(session),
                    "source_id": source_id,
                },
            )

        assert _nvd_state(SqliteSchedulerRepository(engine)).active_sync_session == session
    finally:
        engine.dispose()


def test_repository_get_state_maps_page_error(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        session = _active_session()
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            connection.execute(
                text(
                    "UPDATE source_sync_state SET active_sync_session = :session "
                    "WHERE source_id = :source_id"
                ),
                {
                    "session": serialize_active_sync_session(session),
                    "source_id": source_id,
                },
            )
            connection.execute(
                SyncPageError.__table__.insert().values(
                    **_page_error_values(source_id)
                )
            )

        state = _nvd_state(SqliteSchedulerRepository(engine))
        assert state.page_error == PageErrorState(
            "a" * 64,
            1,
            datetime(2026, 1, 10, 0, 15, tzinfo=timezone.utc),
        )
    finally:
        engine.dispose()


def test_repository_get_state_filters_query_and_does_not_mutate_database(
    inventory_database,
):
    engine = create_sqlite_engine(inventory_database)
    statements = []

    def capture_statement(_connection, _cursor, statement, _parameters, _context, _many):
        statements.append(statement)

    try:
        with engine.connect() as connection:
            before = connection.execute(
                text(
                    "SELECT source.id, source.enabled, source_sync_state.needs_review, "
                    "source_sync_state.cursor FROM source JOIN source_sync_state "
                    "ON source.id = source_sync_state.source_id ORDER BY source.id"
                )
            ).all()

        event.listen(engine, "before_cursor_execute", capture_statement)
        state = SqliteSchedulerRepository(engine).get_state("nvd")
        event.remove(engine, "before_cursor_execute", capture_statement)

        assert state is not None and state.source_code == "nvd"
        assert len(statements) == 1
        statement = statements[0].upper()
        assert statement.lstrip().startswith("SELECT")
        assert "JOIN" in statement
        assert "SOURCE.CODE" in statement
        assert "WHERE" in statement
        assert "CURSOR" not in statement

        with engine.connect() as connection:
            after = connection.execute(
                text(
                    "SELECT source.id, source.enabled, source_sync_state.needs_review, "
                    "source_sync_state.cursor FROM source JOIN source_sync_state "
                    "ON source.id = source_sync_state.source_id ORDER BY source.id"
                )
            ).all()
        assert after == before
    finally:
        if event.contains(engine, "before_cursor_execute", capture_statement):
            event.remove(engine, "before_cursor_execute", capture_statement)
        engine.dispose()


def _page_error_values(source_id, **overrides):
    values = {
        "source_id": source_id,
        "page_error_key": "a" * 64,
        "session_id": "session-1",
        "phase": "initial_history",
        "window_index": 0,
        "failure_count": 1,
        "next_retry_at": "2026-01-10T00:15:00.000000Z",
        "last_error_code": "COLLECTOR_PARSING_ERROR",
        "created_at": "2026-01-10T00:00:00.000000Z",
        "updated_at": "2026-01-10T00:00:00.000000Z",
    }
    values.update(overrides)
    return values


def test_repository_returns_all_sources_in_stable_registry_order(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        states = SqliteSchedulerRepository(engine).list_states()

        assert [state.source_id for state in states] == _source_ids(engine)
        assert [state.source_code for state in states] == [
            "nvd",
            "cisa_kev",
            "nginx_security",
            "ubuntu_oval_cve_resolute",
        ]
        assert all(state.active_sync_session is None for state in states)
        assert all(state.page_error is None for state in states)
    finally:
        engine.dispose()


def test_repository_maps_disabled_source_and_scheduler_checkpoints(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        session = _active_session()
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            connection.execute(
                text("UPDATE source SET enabled = 0 WHERE id = :source_id"),
                {"source_id": source_id},
            )
            connection.execute(
                text(
                    "UPDATE source_sync_state SET active_sync_session = :session, "
                    "data_watermark = NULL, "
                    "last_initial_completed_at = :initial, "
                    "last_incremental_completed_at = :incremental, "
                    "last_reconciliation_completed_at = :reconciliation, "
                    "last_reconciliation_upper_bound = :upper_bound "
                    "WHERE source_id = :source_id"
                ),
                {
                    "session": serialize_active_sync_session(session),
                    "initial": "2026-01-01T00:00:00.000000Z",
                    "incremental": "2026-01-02T00:00:00+00:00",
                    "reconciliation": "2026-01-03T00:00:00Z",
                    "upper_bound": "2026-01-04T00:00:00Z",
                    "source_id": source_id,
                },
            )

        states = SqliteSchedulerRepository(engine).list_states()
        nvd = next(state for state in states if state.source_id == source_id)

        assert nvd.source_code == "nvd"
        assert nvd.source_enabled is False
        assert nvd.active_sync_session == session
        assert nvd.data_watermark is None
        assert nvd.last_initial_completed_at == datetime(2026, 1, 1, tzinfo=timezone.utc)
        assert nvd.last_incremental_completed_at == datetime(2026, 1, 2, tzinfo=timezone.utc)
        assert nvd.last_reconciliation_completed_at == datetime(2026, 1, 3, tzinfo=timezone.utc)
        assert nvd.last_reconciliation_upper_bound == datetime(2026, 1, 4, tzinfo=timezone.utc)
    finally:
        engine.dispose()


def test_repository_fails_closed_when_source_sync_state_is_missing(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            connection.execute(
                text("DELETE FROM source_sync_state WHERE source_id = :source_id"),
                {"source_id": source_id},
            )

        with pytest.raises(
            SyncStateConsistencyError,
            match="SourceSyncState is missing.*code='nvd'",
        ):
            SqliteSchedulerRepository(engine).list_states()

        with engine.connect() as connection:
            assert connection.execute(
                text(
                    "SELECT COUNT(*) FROM source_sync_state WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).scalar_one() == 0
    finally:
        engine.dispose()


@pytest.mark.parametrize("payload_kind", ["malformed", "unsupported_version"])
def test_repository_fails_closed_for_invalid_active_session(
    inventory_database, payload_kind
):
    engine = create_sqlite_engine(inventory_database)
    try:
        source_id = None
        if payload_kind == "malformed":
            payload = "{not-json"
        else:
            payload_data = json.loads(
                serialize_active_sync_session(_active_session())
            )
            payload_data["version"] = SESSION_FORMAT_VERSION + 1
            payload = json.dumps(payload_data)

        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            connection.execute(
                text(
                    "UPDATE source_sync_state SET active_sync_session = :payload "
                    "WHERE source_id = :source_id"
                ),
                {"payload": payload, "source_id": source_id},
            )

        with pytest.raises(
            SyncStateConsistencyError,
            match="ActiveSyncSession is invalid.*code='nvd'",
        ):
            SqliteSchedulerRepository(engine).list_states()

        with engine.connect() as connection:
            assert connection.execute(
                text(
                    "SELECT active_sync_session FROM source_sync_state "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).scalar_one() == payload
    finally:
        engine.dispose()


def test_repository_maps_page_error_without_loading_or_changing_cursor(
    inventory_database,
):
    engine = create_sqlite_engine(inventory_database)
    try:
        session = _active_session()
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            connection.execute(
                text(
                    "UPDATE source_sync_state SET active_sync_session = :session, "
                    "cursor = 'secret-raw-cursor' WHERE source_id = :source_id"
                ),
                {
                    "session": serialize_active_sync_session(session),
                    "source_id": source_id,
                },
            )
            connection.execute(
                SyncPageError.__table__.insert().values(
                    **_page_error_values(source_id)
                )
            )

        state = next(
            item
            for item in SqliteSchedulerRepository(engine).list_states()
            if item.source_id == source_id
        )

        assert state.page_error == PageErrorState(
            "a" * 64,
            1,
            datetime(2026, 1, 10, 0, 15, tzinfo=timezone.utc),
        )
        assert state.active_sync_session == session
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT cursor FROM source_sync_state WHERE source_id = :source_id"),
                {"source_id": source_id},
            ).scalar_one() == "secret-raw-cursor"
    finally:
        engine.dispose()


def test_repository_fails_closed_when_page_error_has_no_matching_session(
    inventory_database,
):
    engine = create_sqlite_engine(inventory_database)
    try:
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            connection.execute(
                SyncPageError.__table__.insert().values(
                    **_page_error_values(source_id)
                )
            )

        with pytest.raises(
            SyncStateConsistencyError,
            match="Page error exists without an active session.*code='nvd'",
        ):
            SqliteSchedulerRepository(engine).list_states()
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "overrides",
    [
        {"session_id": "different-session"},
        {"phase": "incremental"},
        {"window_index": 1},
    ],
)
def test_repository_rejects_page_error_from_another_session_window_or_phase(
    inventory_database, overrides
):
    engine = create_sqlite_engine(inventory_database)
    try:
        session = _active_session()
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            connection.execute(
                text(
                    "UPDATE source_sync_state SET active_sync_session = :session "
                    "WHERE source_id = :source_id"
                ),
                {
                    "session": serialize_active_sync_session(session),
                    "source_id": source_id,
                },
            )
            connection.execute(
                SyncPageError.__table__.insert().values(
                    **_page_error_values(source_id, **overrides)
                )
            )

        with pytest.raises(
            SyncStateConsistencyError,
            match="Page error does not match the active session.*code='nvd'",
        ):
            SqliteSchedulerRepository(engine).list_states()
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("timestamp", "diagnostic"),
    [
        ("bad", "is not a valid ISO 8601 timestamp"),
        ("2026-01-01T00:00:00+07:00", "must be an explicit UTC timestamp"),
    ],
)
def test_repository_rejects_invalid_or_non_utc_persisted_timestamp(
    inventory_database, timestamp, diagnostic
):
    engine = create_sqlite_engine(inventory_database)
    try:
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            connection.execute(
                text(
                    "UPDATE source_sync_state SET last_initial_completed_at = :timestamp "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id, "timestamp": timestamp},
            )

        with pytest.raises(
            SyncStateConsistencyError,
            match="last_initial_completed_at {}.*code='nvd'".format(diagnostic),
        ):
            SqliteSchedulerRepository(engine).list_states()
    finally:
        engine.dispose()


def test_repository_uses_one_read_only_join_for_a_consistent_snapshot(
    inventory_database,
):
    engine = create_sqlite_engine(inventory_database)
    statements = []

    def capture_statement(_connection, _cursor, statement, _parameters, _context, _many):
        statements.append(statement)

    try:
        with engine.connect() as connection:
            before = connection.execute(
                text(
                    "SELECT source.id, source.enabled, source_sync_state.needs_review, "
                    "source_sync_state.cursor FROM source JOIN source_sync_state "
                    "ON source.id = source_sync_state.source_id ORDER BY source.id"
                )
            ).all()

        event.listen(engine, "before_cursor_execute", capture_statement)
        states = SqliteSchedulerRepository(engine).list_states()
        event.remove(engine, "before_cursor_execute", capture_statement)

        assert len(states) == 4
        assert len(statements) == 1
        assert statements[0].lstrip().upper().startswith("SELECT")
        assert "JOIN" in statements[0].upper()
        assert "CURSOR" not in statements[0].upper()

        with engine.connect() as connection:
            after = connection.execute(
                text(
                    "SELECT source.id, source.enabled, source_sync_state.needs_review, "
                    "source_sync_state.cursor FROM source JOIN source_sync_state "
                    "ON source.id = source_sync_state.source_id ORDER BY source.id"
                )
            ).all()
        assert after == before
    finally:
        if event.contains(engine, "before_cursor_execute", capture_statement):
            event.remove(engine, "before_cursor_execute", capture_statement)
        engine.dispose()
