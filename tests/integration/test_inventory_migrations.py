import pytest

pytest.importorskip("sqlalchemy")

from sqlalchemy import inspect, text

from security_agent.db import create_sqlite_engine


def test_migration_creates_inventory_schema_and_default_asset(inventory_database):
    engine = create_sqlite_engine(inventory_database)
    try:
        inspector = inspect(engine)
        assert {
            "inventory_asset",
            "inventory_snapshot",
            "inventory_component",
            "alembic_version",
        }.issubset(set(inspector.get_table_names()))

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
        }.issubset(trigger_names)
    finally:
        engine.dispose()
