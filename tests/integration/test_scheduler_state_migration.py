from pathlib import Path

import pytest

pytest.importorskip("sqlalchemy")
pytest.importorskip("alembic")

from alembic import command
from alembic.config import Config
from sqlalchemy import Boolean, Integer, String, inspect, text
from sqlalchemy.exc import IntegrityError

from security_agent.db import create_sqlite_engine
from security_agent.sources.models import SourceSyncState, SyncPageError, SystemState


PROJECT_ROOT = Path(__file__).parents[2]
PREVIOUS_REVISION = "0006_source_sync_session_state"
NEW_REVISION = "0007_scheduler_state"
NEW_STATE_COLUMNS = {
    "last_initial_completed_at",
    "last_incremental_completed_at",
    "last_reconciliation_completed_at",
    "needs_review",
}


def _run_migration(database_path, revision, *, downgrade=False):
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location",
        str(PROJECT_ROOT / "src" / "security_agent" / "migrations"),
    )
    config.attributes["database_path"] = str(database_path.resolve())
    migration = command.downgrade if downgrade else command.upgrade
    migration(config, revision)


def _nvd_source_id(connection):
    return connection.execute(
        text("SELECT id FROM source WHERE code = 'nvd'")
    ).scalar_one()


def _page_error_values(source_id, **overrides):
    values = {
        "source_id": source_id,
        "page_error_key": "a" * 64,
        "session_id": "session-001",
        "phase": "initial_history",
        "window_index": 0,
        "failure_count": 1,
        "next_retry_at": "2026-01-01T00:15:00.000000Z",
        "last_error_code": "COLLECTOR_PARSING_ERROR",
        "created_at": "2026-01-01T00:00:00.000000Z",
        "updated_at": "2026-01-01T00:00:00.000000Z",
    }
    values.update(overrides)
    return values


def _prepare_system_state_for_downgrade(engine):
    with engine.begin() as connection:
        connection.execute(text("DROP TRIGGER system_state_no_insert_duplicate"))
        connection.execute(text("DROP TRIGGER system_state_no_update"))
        connection.execute(text("DROP TRIGGER system_state_no_delete"))
        connection.execute(text("DELETE FROM system_state WHERE id = 1"))


def test_scheduler_state_migration_upgrade_from_empty_database(tmp_path):
    database_path = tmp_path / "scheduler-state-empty.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        inspector = inspect(engine)
        state_columns = {
            column["name"]: column
            for column in inspector.get_columns("source_sync_state")
        }
        assert NEW_STATE_COLUMNS.issubset(state_columns)
        assert all(state_columns[name]["nullable"] for name in NEW_STATE_COLUMNS - {"needs_review"})
        assert isinstance(state_columns["last_initial_completed_at"]["type"], String)
        assert state_columns["last_initial_completed_at"]["type"].length == 32
        assert isinstance(state_columns["needs_review"]["type"], Boolean)
        assert not state_columns["needs_review"]["nullable"]
        assert "system_state" in inspector.get_table_names()
        assert "sync_page_errors" in inspector.get_table_names()

        with engine.connect() as connection:
            system_started_at = connection.execute(
                text("SELECT system_started_at FROM system_state WHERE id = 1")
            ).scalar_one()
            assert system_started_at.endswith("Z")
            assert connection.execute(
                text(
                    "SELECT COUNT(*) FROM system_state "
                    "WHERE system_started_at = :started_at"
                ),
                {"started_at": system_started_at},
            ).scalar_one() == 1
            assert connection.execute(
                text("SELECT COUNT(*) FROM sync_page_errors")
            ).scalar_one() == 0
            assert connection.execute(
                text("SELECT COUNT(*) FROM source_sync_state WHERE needs_review != 0")
            ).scalar_one() == 0
    finally:
        engine.dispose()


def test_scheduler_state_backfill_preserves_existing_state_and_source_runs(tmp_path):
    database_path = tmp_path / "scheduler-state-existing.sqlite3"
    _run_migration(database_path, PREVIOUS_REVISION)
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            run_id = connection.execute(
                text(
                    "INSERT INTO source_run "
                    "(source_id, started_at, finished_at, status, records_received, "
                    "records_processed, records_created, records_updated, error_code) "
                    "VALUES (:source_id, :started, :finished, 'succeeded', 1, 1, 1, 0, NULL) "
                    "RETURNING id"
                ),
                {
                    "source_id": source_id,
                    "started": "2026-01-01T00:00:00Z",
                    "finished": "2026-01-01T00:01:00Z",
                },
            ).scalar_one()
            connection.execute(
                text(
                    "UPDATE source_sync_state SET status = 'succeeded', "
                    "last_attempt_at = '2026-01-01T00:02:00Z', "
                    "last_success_at = '2026-01-01T00:01:00Z', "
                    "data_watermark = '2026-01-01T00:01:00Z', "
                    "active_sync_session = '{\"session_id\":\"preserve\"}', "
                    "last_reconciliation_upper_bound = '2026-01-01T00:01:00Z', "
                    "cursor = 'preserve-cursor', active_run_id = :run_id, "
                    "lease_expires_at = '2026-01-01T00:06:00Z', "
                    "last_error_code = 'sentinel', consecutive_failures = 2, "
                    "updated_at = '2026-01-01T00:02:00Z' WHERE source_id = :source_id"
                ),
                {"run_id": run_id, "source_id": source_id},
            )

        _run_migration(database_path, NEW_REVISION)
        with engine.connect() as connection:
            state = connection.execute(
                text(
                    "SELECT last_initial_completed_at, last_incremental_completed_at, "
                    "last_reconciliation_completed_at, needs_review, data_watermark, "
                    "active_sync_session, last_reconciliation_upper_bound, cursor, "
                    "active_run_id, lease_expires_at, last_success_at, "
                    "last_attempt_at, last_error_code, consecutive_failures, updated_at "
                    "FROM source_sync_state WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).one()
            run = connection.execute(
                text(
                    "SELECT status, started_at, finished_at, records_received, "
                    "records_processed, records_created, records_updated "
                    "FROM source_run WHERE id = :run_id"
                ),
                {"run_id": run_id},
            ).one()

        assert state == (
            None,
            None,
            None,
            0,
            "2026-01-01T00:01:00Z",
            '{"session_id":"preserve"}',
            "2026-01-01T00:01:00Z",
            "preserve-cursor",
            run_id,
            "2026-01-01T00:06:00Z",
            "2026-01-01T00:01:00Z",
            "2026-01-01T00:02:00Z",
            "sentinel",
            2,
            "2026-01-01T00:02:00Z",
        )
        assert run == (
            "succeeded",
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:01:00Z",
            1,
            1,
            1,
            0,
        )
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "overrides",
    [
        {"page_error_key": "A" * 64},
        {"page_error_key": "g" * 64},
        {"page_error_key": "a" * 63},
        {"session_id": "   "},
        {"phase": "unknown"},
        {"window_index": -1},
        {"failure_count": 0},
    ],
)
def test_sync_page_errors_enforce_checks(tmp_path, overrides):
    database_path = tmp_path / "scheduler-state-checks.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            source_id = _nvd_source_id(connection)
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    SyncPageError.__table__.insert().values(
                        **_page_error_values(source_id, **overrides)
                    )
                )
    finally:
        engine.dispose()


def test_sync_page_errors_enforce_source_uniqueness_and_foreign_key(tmp_path):
    database_path = tmp_path / "scheduler-state-fk.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            source_id = _nvd_source_id(connection)
        with engine.begin() as connection:
            connection.execute(
                SyncPageError.__table__.insert().values(**_page_error_values(source_id))
            )

        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    SyncPageError.__table__.insert().values(
                        **_page_error_values(source_id, page_error_key="b" * 64)
                    )
                )
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    SyncPageError.__table__.insert().values(
                        **_page_error_values(999_999)
                    )
                )
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text("DELETE FROM source_sync_state WHERE source_id = :source_id"),
                    {"source_id": source_id},
                )
    finally:
        engine.dispose()


def test_system_state_rejects_update_delete_and_duplicate_insert(tmp_path):
    database_path = tmp_path / "scheduler-state-system-immutable.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text("UPDATE system_state SET system_started_at = 'changed' WHERE id = 1")
                )
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(text("DELETE FROM system_state WHERE id = 1"))
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "INSERT INTO system_state (id, system_started_at) "
                        "VALUES (1, 'changed')"
                    )
                )
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "INSERT INTO system_state (id, system_started_at) "
                        "VALUES (2, 'invalid')"
                    )
                )
    finally:
        engine.dispose()


def test_scheduler_state_downgrade_succeeds_after_explicit_system_clock_prep(
    tmp_path,
):
    database_path = tmp_path / "scheduler-state-downgrade.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        _prepare_system_state_for_downgrade(engine)
        engine.dispose()
        _run_migration(database_path, PREVIOUS_REVISION, downgrade=True)
        engine = create_sqlite_engine(database_path)
        inspector = inspect(engine)
        assert "system_state" not in inspector.get_table_names()
        assert "sync_page_errors" not in inspector.get_table_names()
        state_columns = {
            column["name"]
            for column in inspector.get_columns("source_sync_state")
        }
        assert state_columns.isdisjoint(NEW_STATE_COLUMNS)
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == PREVIOUS_REVISION
    finally:
        engine.dispose()


@pytest.mark.parametrize("data_kind", ["page_error", "completion", "needs_review", "system_state"])
def test_scheduler_state_downgrade_refusal_is_non_destructive(tmp_path, data_kind):
    database_path = tmp_path / "scheduler-state-refusal-{}.sqlite3".format(data_kind)
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            source_id = _nvd_source_id(connection)
            if data_kind == "page_error":
                connection.execute(
                    SyncPageError.__table__.insert().values(
                        **_page_error_values(source_id)
                    )
                )
            elif data_kind == "completion":
                connection.execute(
                    text(
                        "UPDATE source_sync_state SET last_initial_completed_at = "
                        "'2026-01-01T00:00:00Z' WHERE source_id = :source_id"
                    ),
                    {"source_id": source_id},
                )
            elif data_kind == "needs_review":
                connection.execute(
                    text(
                        "UPDATE source_sync_state SET needs_review = 1 "
                        "WHERE source_id = :source_id"
                    ),
                    {"source_id": source_id},
                )

        with pytest.raises(RuntimeError, match="Cannot downgrade 0007"):
            _run_migration(database_path, PREVIOUS_REVISION, downgrade=True)

        inspector = inspect(engine)
        assert "system_state" in inspector.get_table_names()
        assert "sync_page_errors" in inspector.get_table_names()
        assert NEW_STATE_COLUMNS.issubset(
            {column["name"] for column in inspector.get_columns("source_sync_state")}
        )
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == NEW_REVISION
            assert connection.execute(
                text("SELECT COUNT(*) FROM system_state")
            ).scalar_one() == 1
            if data_kind == "page_error":
                assert connection.execute(
                    text("SELECT COUNT(*) FROM sync_page_errors")
                ).scalar_one() == 1
            if data_kind == "completion":
                assert connection.execute(
                    text(
                        "SELECT last_initial_completed_at FROM source_sync_state "
                        "WHERE source_id = :source_id"
                    ),
                    {"source_id": source_id},
                ).scalar_one() == "2026-01-01T00:00:00Z"
            if data_kind == "needs_review":
                assert connection.execute(
                    text(
                        "SELECT needs_review FROM source_sync_state "
                        "WHERE source_id = :source_id"
                    ),
                    {"source_id": source_id},
                ).scalar_one() == 1
    finally:
        engine.dispose()


def test_models_match_scheduler_state_migration_columns():
    assert isinstance(SourceSyncState.__table__.c.needs_review.type, Boolean)
    assert SourceSyncState.__table__.c.needs_review.nullable is False
    assert SourceSyncState.__table__.c.last_initial_completed_at.type.length == 32
    assert SourceSyncState.__table__.c.last_incremental_completed_at.type.length == 32
    assert SourceSyncState.__table__.c.last_reconciliation_completed_at.type.length == 32
    assert isinstance(SystemState.__table__.c.id.type, Integer)
    assert SystemState.__table__.c.system_started_at.type.length == 32
    assert isinstance(SyncPageError.__table__.c.id.type, Integer)
    assert SyncPageError.__table__.c.page_error_key.type.length == 64
    assert SyncPageError.__table__.c.next_retry_at.type.length == 32
