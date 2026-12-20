"""Migration 0018 adds the durable recovery audit table.

The upgrade creates sync_recovery_audit with its CHECK/FK constraints and the
source index; the downgrade refuses while audit events exist and otherwise
drops the table so a re-upgrade can restore it. All tests use temporary
migrated SQLite databases only.
"""

from pathlib import Path

import pytest

pytest.importorskip("sqlalchemy")
pytest.importorskip("alembic")

from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from security_agent.db import create_sqlite_engine
from security_agent.sources.models import SourceRun, SyncRecoveryAudit


PROJECT_ROOT = Path(__file__).parents[2]
PREVIOUS_REVISION = "0017_page_error_full_snapshot"
NEW_REVISION = "0019_assessment_state_receipts"
SOURCE_CODE = "ubuntu_oval_cve_resolute"


def _run_migration(database_path, revision, *, downgrade=False):
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location",
        str(PROJECT_ROOT / "src" / "security_agent" / "migrations"),
    )
    config.attributes["database_path"] = str(database_path.resolve())
    migration = command.downgrade if downgrade else command.upgrade
    migration(config, revision)


def _source_id(connection, code=SOURCE_CODE):
    return connection.execute(
        text("SELECT id FROM source WHERE code = :code"), {"code": code}
    ).scalar_one()


def _insert_run(engine, source_id):
    with engine.begin() as connection:
        return connection.execute(
            SourceRun.__table__.insert()
            .values(
                source_id=source_id,
                started_at="2026-01-01T00:00:00.000000Z",
                status="failed",
                finished_at="2026-01-01T00:01:00.000000Z",
                records_received=0,
                records_processed=0,
                records_created=0,
                records_updated=0,
                error_code="COLLECTOR_PARSING_ERROR",
            )
            .returning(SourceRun.__table__.c.id)
        ).scalar_one()


def _audit_values(source_id, run_id, **overrides):
    values = {
        "source_id": source_id,
        "action": "retry",
        "session_id": "session-001",
        "phase": "full_snapshot",
        "window_index": 0,
        "cursor_fingerprint": "a" * 64,
        "failure_count": 2,
        "run_id": run_id,
        "operator_reason": "verified upstream feed fix",
        "created_at": "2026-01-01T00:10:00.000000Z",
    }
    values.update(overrides)
    return values


def _audit_ddl(engine):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT sql FROM sqlite_master "
                "WHERE type = 'table' AND name = 'sync_recovery_audit'"
            )
        ).scalar_one()


def _audit_rows(engine):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT id, source_id, action, session_id, phase, window_index, "
                "cursor_fingerprint, failure_count, run_id, operator_reason, "
                "created_at FROM sync_recovery_audit ORDER BY id"
            )
        ).all()


def _head_version(engine):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()


def test_0018_upgrade_creates_the_audit_table_with_constraints(tmp_path):
    database_path = tmp_path / "recovery-audit-upgrade.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        assert _head_version(engine) == NEW_REVISION
        ddl = _audit_ddl(engine)
        for name in (
            "ck_sync_recovery_audit_action",
            "ck_sync_recovery_audit_session_id_nonempty",
            "ck_sync_recovery_audit_phase",
            "ck_sync_recovery_audit_window_index",
            "ck_sync_recovery_audit_failure_count",
            "ck_sync_recovery_audit_cursor_fingerprint_sha256_hex",
            "ck_sync_recovery_audit_operator_reason_nonempty",
            "ck_sync_recovery_audit_created_at_utc_format",
            "fk_sync_recovery_audit_source",
            "fk_sync_recovery_audit_run_source",
        ):
            assert name in ddl

        with engine.connect() as connection:
            index_exists = connection.execute(
                text(
                    "SELECT name FROM sqlite_master WHERE type = 'index' "
                    "AND name = 'ix_sync_recovery_audit_source'"
                )
            ).scalar_one()
        assert index_exists == "ix_sync_recovery_audit_source"

        with engine.connect() as connection:
            source_id = _source_id(connection)
        run_id = _insert_run(engine, source_id)
        with engine.begin() as connection:
            connection.execute(
                SyncRecoveryAudit.__table__.insert().values(
                    **_audit_values(source_id, run_id)
                )
            )
        assert len(_audit_rows(engine)) == 1
    finally:
        engine.dispose()


def test_0018_rejects_invalid_audit_values(tmp_path):
    database_path = tmp_path / "recovery-audit-checks.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            source_id = _source_id(connection)
        run_id = _insert_run(engine, source_id)

        for overrides in (
            {"action": "resume"},
            {"action": ""},
            {"session_id": "   "},
            {"phase": "bogus"},
            {"window_index": -1},
            {"failure_count": 0},
            {"cursor_fingerprint": "A" * 64},
            {"cursor_fingerprint": "a" * 63},
            {"cursor_fingerprint": "g" * 64},
            {"operator_reason": "   "},
            {"created_at": "2026-01-01 00:10:00"},
            {"created_at": "2026-13-01T00:10:00.000000Z"},
        ):
            with pytest.raises(IntegrityError):
                with engine.begin() as connection:
                    connection.execute(
                        SyncRecoveryAudit.__table__.insert().values(
                            **_audit_values(source_id, run_id, **overrides)
                        )
                    )
        assert list(_audit_rows(engine)) == []
    finally:
        engine.dispose()


def test_0018_enforces_the_audit_foreign_keys(tmp_path):
    database_path = tmp_path / "recovery-audit-fks.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            source_id = _source_id(connection)
            nvd_id = connection.execute(
                text("SELECT id FROM source WHERE code = 'nvd'")
            ).scalar_one()
        run_id = _insert_run(engine, source_id)

        # Unknown source.
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    SyncRecoveryAudit.__table__.insert().values(
                        **_audit_values(999_999, run_id)
                    )
                )
        # Run and source must belong together (composite FK).
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    SyncRecoveryAudit.__table__.insert().values(
                        **_audit_values(source_id, run_id + 10_000)
                    )
                )
        # A run of another source cannot be referenced by this source.
        nvd_run_id = _insert_run(engine, nvd_id)
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    SyncRecoveryAudit.__table__.insert().values(
                        **_audit_values(source_id, nvd_run_id)
                    )
                )
        assert list(_audit_rows(engine)) == []
    finally:
        engine.dispose()


def test_0018_downgrade_refuses_existing_events_without_mutation(tmp_path):
    database_path = tmp_path / "recovery-audit-refusal.sqlite3"
    # 0019 drops cleanly (no receipts exist), which leaves the database at
    # 0018 — the revision whose refusal behavior this test verifies.
    _run_migration(database_path, "0018_sync_recovery_audit")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            source_id = _source_id(connection)
        run_id = _insert_run(engine, source_id)
        with engine.begin() as connection:
            connection.execute(
                SyncRecoveryAudit.__table__.insert().values(
                    **_audit_values(source_id, run_id)
                )
            )
        rows_before = _audit_rows(engine)
    finally:
        engine.dispose()

    with pytest.raises(RuntimeError, match="Cannot downgrade 0018"):
        _run_migration(database_path, PREVIOUS_REVISION, downgrade=True)

    engine = create_sqlite_engine(database_path)
    try:
        # The refusal is non-destructive: rows, table and version remain.
        assert _audit_rows(engine) == rows_before
        assert _head_version(engine) == "0018_sync_recovery_audit"
        assert "sync_recovery_audit" in _audit_ddl(engine)
    finally:
        engine.dispose()


def test_0018_downgrade_drops_the_table_when_empty_and_reupgrade_restores(tmp_path):
    database_path = tmp_path / "recovery-audit-downgrade.sqlite3"
    _run_migration(database_path, "head")

    _run_migration(database_path, PREVIOUS_REVISION, downgrade=True)
    engine = create_sqlite_engine(database_path)
    try:
        assert _head_version(engine) == PREVIOUS_REVISION
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text(
                        "SELECT sql FROM sqlite_master "
                        "WHERE type = 'table' AND name = 'sync_recovery_audit'"
                    )
                ).first()
                is None
            )
    finally:
        engine.dispose()

    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        assert _head_version(engine) == NEW_REVISION
        assert "ck_sync_recovery_audit_action" in _audit_ddl(engine)
    finally:
        engine.dispose()


def test_sync_recovery_audit_model_matches_the_migrated_schema(tmp_path):
    database_path = tmp_path / "recovery-audit-model.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        ddl = _audit_ddl(engine)
        model_constraint_names = {
            constraint.name
            for constraint in SyncRecoveryAudit.__table__.constraints
            if getattr(constraint, "name", None)
        }
        expected = {
            "ck_sync_recovery_audit_action",
            "ck_sync_recovery_audit_session_id_nonempty",
            "ck_sync_recovery_audit_phase",
            "ck_sync_recovery_audit_window_index",
            "ck_sync_recovery_audit_failure_count",
            "ck_sync_recovery_audit_cursor_fingerprint_sha256_hex",
            "ck_sync_recovery_audit_operator_reason_nonempty",
            "ck_sync_recovery_audit_created_at_utc_format",
            "fk_sync_recovery_audit_source",
            "fk_sync_recovery_audit_run_source",
        }
        assert expected <= model_constraint_names
        for name in expected:
            assert name in ddl
        index_names = {
            index.name
            for index in SyncRecoveryAudit.__table__.indexes
            if index.name
        }
        assert "ix_sync_recovery_audit_source" in index_names
        with engine.connect() as connection:
            assert connection.execute(
                text(
                    "SELECT name FROM sqlite_master WHERE type = 'index' "
                    "AND name = 'ix_sync_recovery_audit_source' "
                    "AND tbl_name = 'sync_recovery_audit'"
                )
            ).scalar_one() == "ix_sync_recovery_audit_source"
    finally:
        engine.dispose()
