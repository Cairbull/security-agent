"""Migration 0017 widens ck_sync_page_errors_phase without losing rows.

The rebuild must preserve every existing sync_page_errors row and all other
constraints; the downgrade must refuse while full_snapshot page errors exist
and otherwise restore the original CHECK constraint.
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
from security_agent.sources.models import SyncPageError


PROJECT_ROOT = Path(__file__).parents[2]
PREVIOUS_REVISION = "0016_inventory_codename"
NEW_REVISION = "0017_page_error_full_snapshot"


def _run_migration(database_path, revision, *, downgrade=False):
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location",
        str(PROJECT_ROOT / "src" / "security_agent" / "migrations"),
    )
    config.attributes["database_path"] = str(database_path.resolve())
    migration = command.downgrade if downgrade else command.upgrade
    migration(config, revision)


def _source_id(connection, code):
    return connection.execute(
        text("SELECT id FROM source WHERE code = :code"), {"code": code}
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


def _seed_legacy_page_errors(database_path):
    """Upgrade to 0016 and insert one legacy-phase row per seeded source."""
    _run_migration(database_path, PREVIOUS_REVISION)
    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            nvd_id = _source_id(connection, "nvd")
            kev_id = _source_id(connection, "cisa_kev")
        with engine.begin() as connection:
            connection.execute(
                SyncPageError.__table__.insert().values(
                    **_page_error_values(nvd_id, page_error_key="a" * 64)
                )
            )
            connection.execute(
                SyncPageError.__table__.insert().values(
                    **_page_error_values(
                        kev_id,
                        page_error_key="b" * 64,
                        session_id="session-002",
                        phase="incremental",
                    )
                )
            )
        return {"nvd": nvd_id, "cisa_kev": kev_id}
    finally:
        engine.dispose()


def _page_error_ddl(engine):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT sql FROM sqlite_master "
                "WHERE type = 'table' AND name = 'sync_page_errors'"
            )
        ).scalar_one()


def _page_error_rows(engine):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT id, source_id, page_error_key, session_id, phase, "
                "window_index, failure_count, next_retry_at, last_error_code, "
                "created_at, updated_at FROM sync_page_errors ORDER BY id"
            )
        ).all()


def test_0017_upgrade_preserves_rows_and_widens_the_phase_check(tmp_path):
    database_path = tmp_path / "page-error-full-snapshot-upgrade.sqlite3"
    _seed_legacy_page_errors(database_path)
    engine = create_sqlite_engine(database_path)
    try:
        rows_before = _page_error_rows(engine)
        assert len(rows_before) == 2
    finally:
        engine.dispose()

    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        # Every pre-existing row survived the table reconstruction unchanged.
        assert _page_error_rows(engine) == rows_before
        ddl = _page_error_ddl(engine)
        assert "full_snapshot" in ddl
        assert "ck_sync_page_errors_phase" in ddl

        with engine.connect() as connection:
            nginx_id = _source_id(connection, "nginx_security")
            ubuntu_id = _source_id(connection, "ubuntu_oval_cve_resolute")

        # full_snapshot is now a valid phase for a full-snapshot source.
        with engine.begin() as connection:
            connection.execute(
                SyncPageError.__table__.insert().values(
                    **_page_error_values(
                        nginx_id,
                        page_error_key="c" * 64,
                        phase="full_snapshot",
                    )
                )
            )
        # Unknown phases are still rejected.
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    SyncPageError.__table__.insert().values(
                        **_page_error_values(
                            ubuntu_id,
                            page_error_key="e" * 64,
                            phase="bogus",
                        )
                    )
                )
        # Legacy phases remain valid.
        with engine.begin() as connection:
            connection.execute(
                SyncPageError.__table__.insert().values(
                    **_page_error_values(
                        ubuntu_id,
                        page_error_key="d" * 64,
                        phase="reconciliation",
                    )
                )
            )
    finally:
        engine.dispose()


def test_0017_upgrade_preserves_the_other_page_error_constraints(tmp_path):
    database_path = tmp_path / "page-error-full-snapshot-checks.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            nvd_id = _source_id(connection, "nvd")

        for overrides in (
            {"window_index": -1},
            {"failure_count": 0},
            {"page_error_key": "A" * 64},
            {"page_error_key": "a" * 63},
            {"session_id": "   "},
        ):
            with pytest.raises(IntegrityError):
                with engine.begin() as connection:
                    connection.execute(
                        SyncPageError.__table__.insert().values(
                            **_page_error_values(nvd_id, **overrides)
                        )
                    )

        # A valid full_snapshot row persists, then uniqueness and the foreign
        # key are still enforced after the rebuild.
        with engine.begin() as connection:
            connection.execute(
                SyncPageError.__table__.insert().values(
                    **_page_error_values(nvd_id, phase="full_snapshot")
                )
            )
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    SyncPageError.__table__.insert().values(
                        **_page_error_values(nvd_id, page_error_key="b" * 64)
                    )
                )
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    SyncPageError.__table__.insert().values(
                        **_page_error_values(999_999)
                    )
                )
    finally:
        engine.dispose()


def test_0017_downgrade_restores_the_legacy_check_without_data_loss(tmp_path):
    database_path = tmp_path / "page-error-full-snapshot-downgrade.sqlite3"
    _seed_legacy_page_errors(database_path)
    _run_migration(database_path, "head")

    engine = create_sqlite_engine(database_path)
    try:
        rows_before = _page_error_rows(engine)
    finally:
        engine.dispose()

    _run_migration(database_path, PREVIOUS_REVISION, downgrade=True)
    engine = create_sqlite_engine(database_path)
    try:
        assert _page_error_rows(engine) == rows_before
        assert "full_snapshot" not in _page_error_ddl(engine)
        with engine.connect() as connection:
            nginx_id = _source_id(connection, "nginx_security")
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == PREVIOUS_REVISION

        # The original CHECK constraint rejects full_snapshot again.
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    SyncPageError.__table__.insert().values(
                        **_page_error_values(
                            nginx_id,
                            page_error_key="c" * 64,
                            phase="full_snapshot",
                        )
                    )
                )
    finally:
        engine.dispose()


def test_0017_downgrade_refuses_full_snapshot_rows_without_mutation(tmp_path):
    database_path = tmp_path / "page-error-full-snapshot-refusal.sqlite3"
    source_ids = _seed_legacy_page_errors(database_path)
    _run_migration(database_path, "head")

    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            nginx_id = _source_id(connection, "nginx_security")
        with engine.begin() as connection:
            connection.execute(
                SyncPageError.__table__.insert().values(
                    **_page_error_values(
                        nginx_id,
                        page_error_key="c" * 64,
                        session_id="session-003",
                        phase="full_snapshot",
                        window_index=2,
                    )
                )
            )
        rows_before = _page_error_rows(engine)
    finally:
        engine.dispose()

    with pytest.raises(RuntimeError, match="Cannot downgrade 0017"):
        _run_migration(database_path, PREVIOUS_REVISION, downgrade=True)

    engine = create_sqlite_engine(database_path)
    try:
        # The refusal is non-destructive: rows, constraint and version remain.
        assert _page_error_rows(engine) == rows_before
        assert "full_snapshot" in _page_error_ddl(engine)
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == NEW_REVISION
    finally:
        engine.dispose()


def test_sync_page_errors_model_matches_the_migrated_phase_check(tmp_path):
    database_path = tmp_path / "page-error-model-check.sqlite3"
    _run_migration(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        ddl = _page_error_ddl(engine)
        phase_constraints = [
            constraint
            for constraint in SyncPageError.__table__.constraints
            if getattr(constraint, "name", None) == "ck_sync_page_errors_phase"
        ]
        assert len(phase_constraints) == 1
        assert "full_snapshot" in str(phase_constraints[0].sqltext)
        assert "full_snapshot" in ddl
    finally:
        engine.dispose()