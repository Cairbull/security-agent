import pytest

pytest.importorskip("sqlalchemy")
pytest.importorskip("alembic")

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from security_agent.db import create_sqlite_engine


def _upgrade_to_revision(database_path, revision):
    project_root = Path(__file__).parents[2]
    package_directory = project_root / "src" / "security_agent"
    config = Config(str(project_root / "alembic.ini"))
    config.set_main_option("script_location", str(package_directory / "migrations"))
    config.attributes["database_path"] = str(database_path.resolve())
    command.upgrade(config, revision)


def _downgrade_to_revision(database_path, revision):
    project_root = Path(__file__).parents[2]
    package_directory = project_root / "src" / "security_agent"
    config = Config(str(project_root / "alembic.ini"))
    config.set_main_option("script_location", str(package_directory / "migrations"))
    config.attributes["database_path"] = str(database_path.resolve())
    command.downgrade(config, revision)


_IMMUTABILITY_TRIGGERS = {
    "inventory_snapshot_no_update",
    "inventory_snapshot_no_delete",
    "inventory_component_no_update",
    "inventory_component_no_delete",
    "inventory_snapshot_seal_no_duplicate_insert",
    "inventory_snapshot_seal_no_update",
    "inventory_snapshot_seal_no_delete",
    "inventory_component_insert_guard",
}


def _trigger_names(engine):
    with engine.connect() as connection:
        return set(
            connection.execute(
                text("SELECT name FROM sqlite_master WHERE type = 'trigger'")
            ).scalars()
        )


def _seed_legacy_os_component(database_path):
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 1, '2026-01-01T00:00:00Z' FROM inventory_asset "
                    "WHERE asset_key = 'default' RETURNING id"
                )
            ).scalar_one()
            connection.execute(
                text(
                    "INSERT INTO inventory_component "
                    "(snapshot_id, component_type, presence_state, source_type) "
                    "VALUES (:snapshot_id, 'operating_system', 'unknown', 'manual_cli')"
                ),
                {"snapshot_id": snapshot_id},
            )
    finally:
        engine.dispose()


def test_migration_creates_inventory_schema_and_default_asset(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        inspector = inspect(engine)
        assert {
            "inventory_asset",
            "inventory_snapshot",
            "inventory_component",
            "inventory_snapshot_seal",
            "alembic_version",
        }.issubset(set(inspector.get_table_names()))
        assert "diagnostic_context" in {
            column["name"] for column in inspector.get_columns("source_run")
        }
        assert inspector.get_pk_constraint("inventory_snapshot_seal")["constrained_columns"] == [
            "snapshot_id"
        ]
        assert {
            tuple(foreign_key["constrained_columns"])
            for foreign_key in inspector.get_foreign_keys("inventory_snapshot_seal")
        } == {("snapshot_id",)}

        with engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            assert connection.execute(
                text("SELECT asset_key FROM inventory_asset")
            ).scalar_one() == "default"
    finally:
        engine.dispose()


def test_migration_installs_immutability_triggers(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        with engine.connect() as connection:
            trigger_names = set(
                connection.execute(
                    text("SELECT name FROM sqlite_master WHERE type = 'trigger'")
                ).scalars()
            )
        assert {
            "inventory_snapshot_no_update",
            "inventory_snapshot_no_delete",
            "inventory_component_no_update",
            "inventory_component_no_delete",
            "inventory_snapshot_seal_no_duplicate_insert",
            "inventory_snapshot_seal_no_update",
            "inventory_snapshot_seal_no_delete",
            "inventory_component_insert_guard",
        }.issubset(trigger_names)
    finally:
        engine.dispose()


def test_0004_backfills_seals_verbatim_and_can_retry_after_backfill_failure(tmp_path):
    database_path = tmp_path / "inventory-seal-retry.sqlite3"
    _upgrade_to_revision(database_path, "0003_source_record_storage")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 1, 'legacy timestamp, intentionally not normalized' "
                    "FROM inventory_asset WHERE asset_key = 'default' "
                    "RETURNING id"
                )
            ).scalar_one()
            second_snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 2, 'malformed historical timestamp 2' "
                    "FROM inventory_asset WHERE asset_key = 'default' "
                    "RETURNING id"
                )
            ).scalar_one()
            connection.exec_driver_sql(
                "CREATE TABLE inventory_snapshot_seal ("
                "snapshot_id INTEGER NOT NULL PRIMARY KEY, sealed_at VARCHAR(32) NOT NULL, "
                "FOREIGN KEY(snapshot_id) REFERENCES inventory_snapshot(id) ON DELETE RESTRICT)"
            )
            connection.exec_driver_sql(
                "CREATE TRIGGER injected_seal_failure BEFORE INSERT "
                "ON inventory_snapshot_seal BEGIN "
                "SELECT RAISE(ABORT, 'injected migration failure'); END"
            )
    finally:
        engine.dispose()

    with pytest.raises(IntegrityError, match="injected migration failure"):
        _upgrade_to_revision(database_path, "head")

    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("DROP TRIGGER injected_seal_failure")
    finally:
        engine.dispose()

    _upgrade_to_revision(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            seals = dict(
                connection.execute(
                    text("SELECT snapshot_id, sealed_at FROM inventory_snapshot_seal")
                ).all()
            )
            assert seals == {
                snapshot_id: "legacy timestamp, intentionally not normalized",
                second_snapshot_id: "malformed historical timestamp 2",
            }
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == "0019_assessment_state_receipts"
    finally:
        engine.dispose()


def test_0016_adds_nullable_codename_column_without_touching_existing_rows(
    tmp_path,
):
    database_path = tmp_path / "codename-upgrade.sqlite3"
    _upgrade_to_revision(database_path, "0015_ubuntu_oval_source")
    _seed_legacy_os_component(database_path)

    _upgrade_to_revision(database_path, "head")

    engine = create_sqlite_engine(database_path)
    try:
        inspector = inspect(engine)
        columns = {
            column["name"]: column
            for column in inspector.get_columns("inventory_component")
        }
        assert "distribution_codename" in columns
        assert columns["distribution_codename"]["nullable"] is True
        assert columns["distribution_codename"]["type"].length == 128
        with engine.connect() as connection:
            assert connection.execute(
                text(
                    "SELECT distribution_codename FROM inventory_component "
                    "ORDER BY id"
                )
            ).scalars().all() == [None]
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == "0019_assessment_state_receipts"
        assert _IMMUTABILITY_TRIGGERS.issubset(_trigger_names(engine))
    finally:
        engine.dispose()


def test_0016_accepts_codename_values_and_keeps_them_queryable(tmp_path):
    database_path = tmp_path / "codename-values.sqlite3"
    _upgrade_to_revision(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 1, '2026-01-01T00:00:00Z' FROM inventory_asset "
                    "WHERE asset_key = 'default' RETURNING id"
                )
            ).scalar_one()
            connection.execute(
                text(
                    "INSERT INTO inventory_component "
                    "(snapshot_id, component_type, presence_state, source_type, "
                    "distribution_name, distribution_version, "
                    "distribution_codename) "
                    "VALUES (:snapshot_id, 'operating_system', 'present', "
                    "'manual_cli', 'Ubuntu', '26.04', 'resolute')"
                ),
                {"snapshot_id": snapshot_id},
            )
        with engine.connect() as connection:
            assert connection.execute(
                text(
                    "SELECT distribution_codename FROM inventory_component"
                )
            ).scalars().all() == ["resolute"]
    finally:
        engine.dispose()


def test_0016_downgrade_removes_codename_and_preserves_rows_and_triggers(
    tmp_path,
):
    database_path = tmp_path / "codename-downgrade.sqlite3"
    _upgrade_to_revision(database_path, "head")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 1, '2026-01-01T00:00:00Z' FROM inventory_asset "
                    "WHERE asset_key = 'default' RETURNING id"
                )
            ).scalar_one()
            connection.execute(
                text(
                    "INSERT INTO inventory_component "
                    "(snapshot_id, component_type, presence_state, source_type, "
                    "distribution_name, distribution_version, "
                    "distribution_codename) "
                    "VALUES (:snapshot_id, 'operating_system', 'present', "
                    "'manual_cli', 'Ubuntu', '26.04', 'resolute')"
                ),
                {"snapshot_id": snapshot_id},
            )
    finally:
        engine.dispose()

    _downgrade_to_revision(database_path, "0015_ubuntu_oval_source")

    engine = create_sqlite_engine(database_path)
    try:
        inspector = inspect(engine)
        column_names = {
            column["name"]
            for column in inspector.get_columns("inventory_component")
        }
        assert "distribution_codename" not in column_names
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == "0015_ubuntu_oval_source"
            row = connection.execute(
                text(
                    "SELECT component_type, presence_state, distribution_name, "
                    "distribution_version FROM inventory_component"
                )
            ).one()
        assert tuple(row) == ("operating_system", "present", "Ubuntu", "26.04")
        assert _IMMUTABILITY_TRIGGERS.issubset(_trigger_names(engine))
    finally:
        engine.dispose()
