from pathlib import Path

import pytest

pytest.importorskip("sqlalchemy")
pytest.importorskip("alembic")

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text

from security_agent.db import create_sqlite_engine
from security_agent.migration_runner import upgrade_database


def _upgrade_to_revision(database_path, revision):
    project_root = Path(__file__).parents[2]
    package_directory = project_root / "src" / "security_agent"
    config = Config(str(project_root / "alembic.ini"))
    config.set_main_option("script_location", str(package_directory / "migrations"))
    config.attributes["database_path"] = str(database_path.resolve())
    command.upgrade(config, revision)


def test_0003_upgrades_existing_0002_database_without_losing_registry_or_inventory(
    tmp_path,
):
    database_path = tmp_path / "upgrade-from-0002.sqlite3"
    _upgrade_to_revision(database_path, "0002_source_registry")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            connection.execute(
                text("UPDATE source SET enabled = 1 WHERE code = 'nvd'")
            )
            connection.execute(
                text(
                    "UPDATE source_sync_state SET status = 'failed', cursor = 'keep-me' "
                    "WHERE source_id = (SELECT id FROM source WHERE code = 'nvd')"
                )
            )
            connection.execute(
                text("INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                     "SELECT id, 1, '2026-01-01T00:00:00Z' FROM inventory_asset "
                     "WHERE asset_key = 'default'")
            )
    finally:
        engine.dispose()

    upgrade_database(database_path)
    engine = create_sqlite_engine(database_path)
    try:
        inspector = inspect(engine)
        assert {"source_record", "source_record_revision"}.issubset(
            set(inspector.get_table_names())
        )
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT revision FROM inventory_snapshot")
            ).scalar_one() == 1
            assert connection.execute(
                text(
                    "SELECT source.enabled, source_sync_state.status, "
                    "source_sync_state.cursor FROM source JOIN source_sync_state "
                    "ON source.id = source_sync_state.source_id WHERE source.code = 'nvd'"
                )
            ).one() == (1, "failed", "keep-me")
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == "0004_inventory_snapshot_seal"
    finally:
        engine.dispose()


def test_migration_installs_composite_keys_and_append_only_triggers(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        inspector = inspect(engine)
        revision_fks = inspector.get_foreign_keys("source_record_revision")
        assert {
            tuple(fk["constrained_columns"])
            for fk in revision_fks
        } >= {
            ("source_record_id", "source_id"),
            ("source_run_id", "source_id"),
        }
        assert "uq_source_run_id_source" in {
            index["name"] for index in inspector.get_indexes("source_run")
        }
        with engine.connect() as connection:
            triggers = set(
                connection.execute(
                    text("SELECT name FROM sqlite_master WHERE type='trigger'")
                ).scalars()
            )
        assert {
            "source_record_identity_immutable",
            "source_record_revision_no_update",
            "source_record_revision_no_delete",
        }.issubset(triggers)
    finally:
        engine.dispose()
