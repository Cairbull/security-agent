from datetime import datetime, timezone
import re
from pathlib import Path

import pytest

pytest.importorskip("sqlalchemy")
pytest.importorskip("alembic")

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from security_agent.db import create_sqlite_engine
from security_agent.sources.models import SourceRun, SourceSyncState


PROJECT_ROOT = Path(__file__).parents[2]


def _upgrade_to_revision(database_path, revision):
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location",
        str(PROJECT_ROOT / "src" / "security_agent" / "migrations"),
    )
    config.attributes["database_path"] = str(database_path.resolve())
    command.upgrade(config, revision)


def _downgrade_to_revision(database_path, revision):
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location",
        str(PROJECT_ROOT / "src" / "security_agent" / "migrations"),
    )
    config.attributes["database_path"] = str(database_path.resolve())
    command.downgrade(config, revision)


def _insert_run(connection, source_id, *, status="running"):
    return connection.execute(
        SourceRun.__table__.insert()
        .values(
            source_id=source_id,
            started_at="2026-01-01T00:00:00Z",
            finished_at=None if status == "running" else "2026-01-01T00:01:00Z",
            status=status,
            records_received=2,
            records_processed=2,
            records_created=1,
            records_updated=1,
        )
        .returning(SourceRun.id)
    ).scalar_one()


def test_0005_migration_closes_legacy_runs_and_preserves_sync_state(tmp_path):
    database_path = tmp_path / "legacy-running.sqlite3"
    _upgrade_to_revision(database_path, "0004_inventory_snapshot_seal")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            source_id = connection.execute(
                text("SELECT id FROM source WHERE code = 'nvd'")
            ).scalar_one()
            connection.execute(
                text(
                    "UPDATE source_sync_state SET status = 'running', "
                    "last_attempt_at = '2026-01-01T00:00:00Z', "
                    "last_success_at = '2025-12-31T00:00:00Z', "
                    "cursor = 'preserve-this-cursor', last_error_code = NULL, "
                    "consecutive_failures = 2, updated_at = '2026-01-01T00:00:00Z' "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            )
            run_id = _insert_run(connection, source_id)
        engine.dispose()

        _upgrade_to_revision(database_path, "head")
        engine = create_sqlite_engine(database_path)
        with engine.connect() as connection:
            run = connection.execute(
                text(
                    "SELECT status, finished_at, error_code, records_received, "
                    "records_processed, records_created, records_updated "
                    "FROM source_run WHERE id = :run_id"
                ),
                {"run_id": run_id},
            ).one()
            state = connection.execute(
                text(
                    "SELECT status, last_attempt_at, last_success_at, cursor, "
                    "last_error_code, consecutive_failures, updated_at, "
                    "active_run_id, lease_expires_at FROM source_sync_state "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).one()

        assert run[0] == "failed"
        assert run[1] is not None
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z", run[1])
        parsed_finished_at = datetime.fromisoformat(run[1].replace("Z", "+00:00"))
        assert parsed_finished_at.utcoffset() == timezone.utc.utcoffset(None)
        assert run[2:] == ("RUN_INTERRUPTED", 2, 2, 1, 1)
        assert state == (
            "failed",
            "2026-01-01T00:00:00Z",
            "2025-12-31T00:00:00Z",
            "preserve-this-cursor",
            "RUN_INTERRUPTED",
            3,
            "2026-01-01T00:00:00Z",
            None,
            None,
        )
    finally:
        engine.dispose()


@pytest.mark.parametrize("legacy_status", ["succeeded", "never_run"])
def test_interrupted_run_fails_non_running_sync_state_once(tmp_path, legacy_status):
    database_path = tmp_path / f"legacy-{legacy_status}.sqlite3"
    _upgrade_to_revision(database_path, "0004_inventory_snapshot_seal")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            source_id = connection.execute(
                text("SELECT id FROM source WHERE code = 'nvd'")
            ).scalar_one()
            connection.execute(
                text(
                    "UPDATE source_sync_state SET status = :status, "
                    "last_attempt_at = 'attempt-kept', "
                    "last_success_at = 'success-kept', "
                    "cursor = 'cursor-kept', consecutive_failures = 4, "
                    "updated_at = 'updated-kept' WHERE source_id = :source_id"
                ),
                {"status": legacy_status, "source_id": source_id},
            )
            _insert_run(connection, source_id)
        engine.dispose()

        _upgrade_to_revision(database_path, "head")
        engine = create_sqlite_engine(database_path)
        with engine.connect() as connection:
            state = connection.execute(
                text(
                    "SELECT status, last_attempt_at, last_success_at, cursor, "
                    "last_error_code, consecutive_failures, updated_at, "
                    "active_run_id, lease_expires_at FROM source_sync_state "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).one()
        assert state == (
            "failed",
            "attempt-kept",
            "success-kept",
            "cursor-kept",
            "RUN_INTERRUPTED",
            5,
            "updated-kept",
            None,
            None,
        )
    finally:
        engine.dispose()


def test_multiple_interrupted_runs_increment_source_failure_count_once(tmp_path):
    database_path = tmp_path / "multiple-legacy-runs.sqlite3"
    _upgrade_to_revision(database_path, "0004_inventory_snapshot_seal")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            source_id = connection.execute(
                text("SELECT id FROM source WHERE code = 'nvd'")
            ).scalar_one()
            connection.execute(
                text(
                    "UPDATE source_sync_state SET status = 'running', "
                    "consecutive_failures = 4 WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            )
            [_insert_run(connection, source_id) for _ in range(3)]
        engine.dispose()

        _upgrade_to_revision(database_path, "head")
        engine = create_sqlite_engine(database_path)
        with engine.connect() as connection:
            assert connection.execute(
                text(
                    "SELECT count(*) FROM source_run WHERE source_id = :source_id "
                    "AND status = 'failed' AND error_code = 'RUN_INTERRUPTED'"
                ),
                {"source_id": source_id},
            ).scalar_one() == 3
            assert connection.execute(
                text(
                    "SELECT consecutive_failures FROM source_sync_state "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).scalar_one() == 5
    finally:
        engine.dispose()


@pytest.mark.parametrize("legacy_status", ["running", "succeeded", "never_run"])
def test_sync_state_without_interrupted_run_is_unchanged(tmp_path, legacy_status):
    database_path = tmp_path / f"sync-{legacy_status}-without-run.sqlite3"
    _upgrade_to_revision(database_path, "0004_inventory_snapshot_seal")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            source_id = connection.execute(
                text("SELECT id FROM source WHERE code = 'nvd'")
            ).scalar_one()
            connection.execute(
                text(
                    "UPDATE source_sync_state SET status = :status, cursor = 'keep', "
                    "last_attempt_at = 'attempt', last_success_at = 'success', "
                    "last_error_code = 'existing-error', consecutive_failures = 2, "
                    "updated_at = 'updated' WHERE source_id = :source_id"
                ),
                {"status": legacy_status, "source_id": source_id},
            )
        engine.dispose()

        _upgrade_to_revision(database_path, "head")
        engine = create_sqlite_engine(database_path)
        with engine.connect() as connection:
            state = connection.execute(
                text(
                    "SELECT status, cursor, last_attempt_at, last_success_at, "
                    "last_error_code, consecutive_failures, updated_at, "
                    "active_run_id, lease_expires_at "
                    "FROM source_sync_state WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).one()
        assert state == (
            legacy_status,
            "keep",
            "attempt",
            "success",
            "existing-error",
            2,
            "updated",
            None,
            None,
        )
    finally:
        engine.dispose()


def test_0005_downgrade_and_reapplication_preserve_existing_data(tmp_path):
    database_path = tmp_path / "downgrade-reapply.sqlite3"
    _upgrade_to_revision(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            source_id = connection.execute(
                text("SELECT id FROM source WHERE code = 'nvd'")
            ).scalar_one()
            run_id = _insert_run(connection, source_id, status="succeeded")
            connection.execute(
                text(
                    "UPDATE source_sync_state SET cursor = 'keep-through-downgrade', "
                    "last_success_at = '2026-01-01T00:01:00Z' "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            )
            # Migration 0007 protects its system clock row; explicitly prepare
            # that schema-owned state before testing a downgrade below 0007.
            connection.execute(text("DROP TRIGGER system_state_no_insert_duplicate"))
            connection.execute(text("DROP TRIGGER system_state_no_update"))
            connection.execute(text("DROP TRIGGER system_state_no_delete"))
            connection.execute(text("DELETE FROM system_state WHERE id = 1"))
        engine.dispose()

        _downgrade_to_revision(database_path, "0004_inventory_snapshot_seal")
        engine = create_sqlite_engine(database_path)
        inspector = inspect(engine)
        assert "active_run_id" not in {
            column["name"] for column in inspector.get_columns("source_sync_state")
        }
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT id FROM source_run WHERE id = :run_id"),
                {"run_id": run_id},
            ).scalar_one() == run_id
            assert connection.execute(
                text(
                    "SELECT cursor FROM source_sync_state WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).scalar_one() == "keep-through-downgrade"
        engine.dispose()

        _upgrade_to_revision(database_path, "head")
        engine = create_sqlite_engine(database_path)
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT status FROM source_run WHERE id = :run_id"),
                {"run_id": run_id},
            ).scalar_one() == "succeeded"
            assert connection.execute(
                text(
                    "SELECT cursor, active_run_id, lease_expires_at "
                    "FROM source_sync_state WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).one() == ("keep-through-downgrade", None, None)
    finally:
        engine.dispose()


def test_sync_state_model_and_migration_have_lease_columns_and_constraints(
    inventory_engine,
):
    inspector = inspect(inventory_engine)
    columns = {column["name"] for column in inspector.get_columns("source_sync_state")}
    assert {"active_run_id", "lease_expires_at"}.issubset(columns)
    assert "ck_source_sync_state_active_run_lease_pair" in {
        constraint["name"]
        for constraint in inspector.get_check_constraints("source_sync_state")
    }
    foreign_keys = inspector.get_foreign_keys("source_sync_state")
    assert any(
        fk["name"] == "fk_source_sync_state_active_run_source"
        and fk["constrained_columns"] == ["active_run_id", "source_id"]
        and fk["referred_table"] == "source_run"
        and fk["referred_columns"] == ["id", "source_id"]
        for fk in foreign_keys
    )
    assert set(SourceSyncState.__table__.columns.keys()).issubset(columns)


def test_sync_state_accepts_empty_and_same_source_active_run(inventory_engine):
    with inventory_engine.connect() as connection:
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'nvd'")
        ).scalar_one()
        assert connection.execute(
            text(
                "SELECT active_run_id, lease_expires_at FROM source_sync_state "
                "WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        ).one() == (None, None)
    with inventory_engine.begin() as connection:
        run_id = _insert_run(connection, source_id)
        connection.execute(
            SourceSyncState.__table__.update()
            .where(SourceSyncState.source_id == source_id)
            .values(active_run_id=run_id, lease_expires_at="2026-01-01T00:05:00Z")
        )
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text(
                "SELECT active_run_id, lease_expires_at FROM source_sync_state "
                "WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        ).one() == (run_id, "2026-01-01T00:05:00Z")


@pytest.mark.parametrize(
    "active_run_id, lease_expires_at",
    [(1, None), (None, "2026-01-01T00:05:00Z")],
)
def test_sync_state_rejects_partially_populated_lease(
    inventory_engine, active_run_id, lease_expires_at
):
    with inventory_engine.connect() as connection:
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'nvd'")
        ).scalar_one()
    with pytest.raises(IntegrityError):
        with inventory_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_sync_state SET active_run_id = :run_id, "
                    "lease_expires_at = :expires_at WHERE source_id = :source_id"
                ),
                {
                    "run_id": active_run_id,
                    "expires_at": lease_expires_at,
                    "source_id": source_id,
                },
            )


def test_sync_state_rejects_partial_lease_on_direct_sql_insert(inventory_engine):
    with inventory_engine.begin() as connection:
        source_id = connection.execute(
            text(
                "INSERT INTO source "
                "(code, name, source_type, provider, enabled, created_at, updated_at) "
                "VALUES ('direct-sql', 'Direct SQL', 'vendor_advisory', 'test', "
                "0, 'now', 'now') RETURNING id"
            )
        ).scalar_one()
    with pytest.raises(IntegrityError):
        with inventory_engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO source_sync_state "
                    "(source_id, status, consecutive_failures, updated_at, "
                    "active_run_id, lease_expires_at) "
                    "VALUES (:source_id, 'never_run', 0, 'now', NULL, "
                    "'2026-01-01T00:05:00Z')"
                ),
                {"source_id": source_id},
            )


def test_sync_state_rejects_active_run_from_another_source(inventory_engine):
    with inventory_engine.begin() as connection:
        nvd_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'nvd'")
        ).scalar_one()
        cisa_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'cisa_kev'")
        ).scalar_one()
        run_id = _insert_run(connection, cisa_id)

    with pytest.raises(IntegrityError):
        with inventory_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_sync_state SET active_run_id = :run_id, "
                    "lease_expires_at = '2026-01-01T00:05:00Z' "
                    "WHERE source_id = :source_id"
                ),
                {"run_id": run_id, "source_id": nvd_id},
            )


def test_sync_state_rejects_active_lease_run_deletion(inventory_engine):
    with inventory_engine.begin() as connection:
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'nvd'")
        ).scalar_one()
        run_id = _insert_run(connection, source_id)
        connection.execute(
            text(
                "UPDATE source_sync_state SET active_run_id = :run_id, "
                "lease_expires_at = '2026-01-01T00:05:00Z' "
                "WHERE source_id = :source_id"
            ),
            {"run_id": run_id, "source_id": source_id},
        )
    with pytest.raises(IntegrityError):
        with inventory_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM source_run WHERE id = :run_id"),
                {"run_id": run_id},
            )


def test_0005_upgrade_rolls_back_legacy_updates_on_injected_failure(tmp_path):
    database_path = tmp_path / "atomic-0005.sqlite3"
    _upgrade_to_revision(database_path, "0004_inventory_snapshot_seal")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            source_id = connection.execute(
                text("SELECT id FROM source WHERE code = 'nvd'")
            ).scalar_one()
            run_id = _insert_run(connection, source_id)
            connection.execute(
                text(
                    "UPDATE source_sync_state SET status = 'running', "
                    "cursor = 'atomic-cursor', consecutive_failures = 2 "
                    "WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            )
            connection.execute(
                text(
                    "CREATE TRIGGER inject_0005_failure "
                    "BEFORE UPDATE ON source_sync_state BEGIN "
                    "SELECT RAISE(ABORT, 'injected 0005 failure'); END"
                )
            )
    finally:
        engine.dispose()

    with pytest.raises(IntegrityError, match="injected 0005 failure"):
        _upgrade_to_revision(database_path, "head")

    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == "0004_inventory_snapshot_seal"
            run = connection.execute(
                text(
                    "SELECT status, finished_at, error_code FROM source_run "
                    "WHERE id = :run_id"
                ),
                {"run_id": run_id},
            ).one()
            state = connection.execute(
                text(
                    "SELECT status, cursor, consecutive_failures, last_error_code "
                    "FROM source_sync_state WHERE source_id = :source_id"
                ),
                {"source_id": source_id},
            ).one()
            columns = {
                column["name"]
                for column in inspect(connection).get_columns("source_sync_state")
            }
        assert run == ("running", None, None)
        assert state == ("running", "atomic-cursor", 2, None)
        assert "active_run_id" not in columns
    finally:
        engine.dispose()
