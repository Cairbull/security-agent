import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("sqlalchemy")

from sqlalchemy import inspect, text

from security_agent.db import create_sqlite_engine


def test_source_registry_migration_preserves_inventory_and_seeds_sources(
    inventory_database,
):
    engine = create_sqlite_engine(inventory_database)
    try:
        inspector = inspect(engine)
        assert {"source", "source_sync_state", "source_run"}.issubset(
            set(inspector.get_table_names())
        )
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT asset_key FROM inventory_asset")
            ).scalar_one() == "default"
            rows = connection.execute(
                text(
                    "SELECT source.code, source.enabled, source_sync_state.status "
                    "FROM source JOIN source_sync_state "
                    "ON source_sync_state.source_id = source.id ORDER BY source.code"
                )
            ).all()
        assert rows == [
            ("cisa_kev", 0, "never_run"),
            ("nginx_security", 0, "never_run"),
            ("nvd", 0, "never_run"),
            ("ubuntu_oval_cve_resolute", 0, "never_run"),
        ]
    finally:
        engine.dispose()


def test_source_registry_has_foreign_keys_and_run_index(inventory_engine):
    inspector = inspect(inventory_engine)
    assert inspector.get_pk_constraint("source_sync_state")["constrained_columns"] == [
        "source_id"
    ]
    assert {
        foreign_key["referred_table"]
        for foreign_key in inspector.get_foreign_keys("source_sync_state")
    } == {"source", "source_run"}
    assert inspector.get_foreign_keys("source_run")[0]["referred_table"] == "source"
    assert "ix_source_run_source_started" in {
        index["name"] for index in inspector.get_indexes("source_run")
    }


def test_re_registering_sources_preserves_operator_and_sync_state(inventory_engine):
    migration_path = (
        Path(__file__).parents[2]
        / "src"
        / "security_agent"
        / "migrations"
        / "versions"
        / "0002_source_registry.py"
    )
    spec = importlib.util.spec_from_file_location(
        "source_registry_migration", migration_path
    )
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    with inventory_engine.begin() as connection:
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'nvd'")
        ).scalar_one()
        connection.execute(
            text("UPDATE source SET enabled = 1 WHERE id = :source_id"),
            {"source_id": source_id},
        )
        connection.execute(
            text(
                "UPDATE source_sync_state SET status = 'failed', cursor = 'cursor-v1', "
                "consecutive_failures = 2 WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        )
        migration._register_sources(connection, "2026-01-01T00:00:00Z")
        persisted = connection.execute(
            text(
                "SELECT source.enabled, source_sync_state.status, source_sync_state.cursor, "
                "source_sync_state.consecutive_failures FROM source "
                "JOIN source_sync_state ON source_sync_state.source_id = source.id "
                "WHERE source.code = 'nvd'"
            )
        ).one()
        source_count = connection.execute(text("SELECT count(*) FROM source")).scalar_one()
        state_count = connection.execute(
            text("SELECT count(*) FROM source_sync_state")
        ).scalar_one()

    assert persisted == (1, "failed", "cursor-v1", 2)
    assert source_count == state_count == 4


def test_re_registering_ubuntu_oval_source_preserves_operator_and_sync_state(
    inventory_engine,
):
    migration_path = (
        Path(__file__).parents[2]
        / "src"
        / "security_agent"
        / "migrations"
        / "versions"
        / "0015_ubuntu_oval_source.py"
    )
    spec = importlib.util.spec_from_file_location(
        "ubuntu_oval_source_migration", migration_path
    )
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    with inventory_engine.begin() as connection:
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'ubuntu_oval_cve_resolute'")
        ).scalar_one()
        connection.execute(
            text("UPDATE source SET enabled = 1 WHERE id = :source_id"),
            {"source_id": source_id},
        )
        connection.execute(
            text(
                "UPDATE source_sync_state SET status = 'succeeded', "
                "last_success_at = '2026-01-09T00:00:00Z', cursor = 'cursor-v1' "
                "WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        )
        migration._register_ubuntu_oval_source(connection, "2026-01-01T00:00:00Z")
        persisted = connection.execute(
            text(
                "SELECT source.enabled, source.source_type, source.provider, "
                "source_sync_state.status, source_sync_state.last_success_at, "
                "source_sync_state.cursor FROM source "
                "JOIN source_sync_state ON source_sync_state.source_id = source.id "
                "WHERE source.code = 'ubuntu_oval_cve_resolute'"
            )
        ).one()
        source_count = connection.execute(text("SELECT count(*) FROM source")).scalar_one()
        state_count = connection.execute(
            text("SELECT count(*) FROM source_sync_state")
        ).scalar_one()

    assert persisted == (
        1,
        "vendor_advisory",
        "Canonical",
        "succeeded",
        "2026-01-09T00:00:00Z",
        "cursor-v1",
    )
    assert source_count == state_count == 4
