from pathlib import Path

import pytest

pytest.importorskip("sqlalchemy")
pytest.importorskip("alembic")

from alembic import command
from alembic.config import Config
from sqlalchemy import String, Text, inspect, text

from security_agent.db import create_sqlite_engine
from security_agent.sources.models import SourceRun, SourceSyncState


PROJECT_ROOT = Path(__file__).parents[2]
PREVIOUS_REVISION = "0005_source_sync_lease"
NEW_REVISION = "0006_source_sync_session_state"
NEW_COLUMNS = {
    "data_watermark",
    "active_sync_session",
    "last_reconciliation_upper_bound",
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


def _insert_succeeded_run(connection, source_id):
    return connection.execute(
        SourceRun.__table__.insert()
        .values(
            source_id=source_id,
            started_at="2026-01-01T00:00:00Z",
            finished_at="2026-01-01T00:01:00Z",
            status="succeeded",
            records_received=4,
            records_processed=4,
            records_created=2,
            records_updated=2,
            error_code=None,
        )
        .returning(SourceRun.id)
    ).scalar_one()


def test_session_state_migration_upgrade_downgrade_and_reupgrade(tmp_path):
    database_path = tmp_path / "sync-session-state.sqlite3"
    _run_migration(database_path, PREVIOUS_REVISION)
    engine = create_sqlite_engine(database_path)
    try:
        original_columns = {
            column["name"] for column in inspect(engine).get_columns("source_sync_state")
        }
        assert original_columns.isdisjoint(NEW_COLUMNS)

        with engine.begin() as connection:
            source_id = connection.execute(
                text("SELECT id FROM source WHERE code = 'nvd'")
            ).scalar_one()
            run_id = _insert_succeeded_run(connection, source_id)
            connection.execute(
                text(
                    "UPDATE source_sync_state SET status = 'succeeded', "
                    "last_attempt_at = '2026-01-01T00:02:00Z', "
                    "last_success_at = '2026-01-01T00:01:00Z', "
                    "cursor = 'keep-this-cursor', active_run_id = :run_id, "
                    "lease_expires_at = '2026-01-01T00:06:00Z', "
                    "last_error_code = 'sentinel-error', consecutive_failures = 3, "
                    "updated_at = '2026-01-01T00:02:00Z' "
                    "WHERE source_id = :source_id"
                ),
                {"run_id": run_id, "source_id": source_id},
            )
        engine.dispose()

        _run_migration(database_path, NEW_REVISION)
        engine = create_sqlite_engine(database_path)
        inspector = inspect(engine)
        columns = {
            column["name"]: column
            for column in inspector.get_columns("source_sync_state")
        }
        assert NEW_COLUMNS.issubset(columns)
        assert {name for name in columns if name not in NEW_COLUMNS} == original_columns
        assert isinstance(columns["data_watermark"]["type"], String)
        assert columns["data_watermark"]["type"].length == 32
        assert isinstance(columns["active_sync_session"]["type"], Text)
        assert isinstance(columns["last_reconciliation_upper_bound"]["type"], String)
        assert columns["last_reconciliation_upper_bound"]["type"].length == 32
        assert all(columns[name]["nullable"] for name in NEW_COLUMNS)

        with engine.connect() as connection:
            state = connection.execute(
                text(
                    "SELECT data_watermark, active_sync_session, "
                    "last_reconciliation_upper_bound, status, last_attempt_at, "
                    "last_success_at, cursor, active_run_id, lease_expires_at, "
                    "last_error_code, consecutive_failures, updated_at "
                    "FROM source_sync_state WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).one()
            run_before_downgrade = connection.execute(
                text(
                    "SELECT source_id, started_at, finished_at, status, "
                    "records_received, records_processed, records_created, "
                    "records_updated, error_code FROM source_run WHERE id = :run_id"
                ),
                {"run_id": run_id},
            ).one()

        assert state == (
            None,
            None,
            None,
            "succeeded",
            "2026-01-01T00:02:00Z",
            "2026-01-01T00:01:00Z",
            "keep-this-cursor",
            run_id,
            "2026-01-01T00:06:00Z",
            "sentinel-error",
            3,
            "2026-01-01T00:02:00Z",
        )
        assert run_before_downgrade == (
            source_id,
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:01:00Z",
            "succeeded",
            4,
            4,
            2,
            2,
            None,
        )
        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_sync_state SET "
                    "data_watermark = '2026-01-02T00:00:00Z', "
                    "active_sync_session = '{\"session\":\"persisted\"}', "
                    "last_reconciliation_upper_bound = '2026-01-02T00:00:00Z' "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            )
        assert connection_revision(engine) == NEW_REVISION
        engine.dispose()

        _run_migration(database_path, PREVIOUS_REVISION, downgrade=True)
        engine = create_sqlite_engine(database_path)
        downgraded_columns = {
            column["name"]
            for column in inspect(engine).get_columns("source_sync_state")
        }
        assert downgraded_columns == original_columns
        with engine.connect() as connection:
            state_after_downgrade = connection.execute(
                text(
                    "SELECT status, last_attempt_at, last_success_at, cursor, "
                    "active_run_id, lease_expires_at, last_error_code, "
                    "consecutive_failures, updated_at FROM source_sync_state "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).one()
            run_after_downgrade = connection.execute(
                text(
                    "SELECT status, records_received, records_processed "
                    "FROM source_run WHERE id = :run_id"
                ),
                {"run_id": run_id},
            ).one()
            assert connection_revision(engine) == PREVIOUS_REVISION
        assert state_after_downgrade == (
            "succeeded",
            "2026-01-01T00:02:00Z",
            "2026-01-01T00:01:00Z",
            "keep-this-cursor",
            run_id,
            "2026-01-01T00:06:00Z",
            "sentinel-error",
            3,
            "2026-01-01T00:02:00Z",
        )
        assert run_after_downgrade == ("succeeded", 4, 4)
        engine.dispose()

        _run_migration(database_path, NEW_REVISION)
        engine = create_sqlite_engine(database_path)
        try:
            with engine.connect() as connection:
                state_after_reupgrade = connection.execute(
                    text(
                        "SELECT data_watermark, active_sync_session, "
                        "last_reconciliation_upper_bound, cursor, last_success_at "
                        "FROM source_sync_state WHERE source_id = :source_id"
                    ),
                    {"source_id": source_id},
                ).one()
                assert connection_revision(engine) == NEW_REVISION
            assert state_after_reupgrade == (
                None,
                None,
                None,
                "keep-this-cursor",
                "2026-01-01T00:01:00Z",
            )
        finally:
            engine.dispose()
    finally:
        engine.dispose()


def test_model_maps_session_state_columns_to_project_types():
    columns = SourceSyncState.__table__.columns

    assert isinstance(columns.data_watermark.type, String)
    assert columns.data_watermark.type.length == 32
    assert columns.data_watermark.nullable
    assert isinstance(columns.active_sync_session.type, Text)
    assert columns.active_sync_session.nullable
    assert isinstance(columns.last_reconciliation_upper_bound.type, String)
    assert columns.last_reconciliation_upper_bound.type.length == 32
    assert columns.last_reconciliation_upper_bound.nullable


def connection_revision(engine):
    with engine.connect() as connection:
        return connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
