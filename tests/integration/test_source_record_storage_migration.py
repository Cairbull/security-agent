from pathlib import Path

import pytest

pytest.importorskip("sqlalchemy")
pytest.importorskip("alembic")

from alembic import command
from alembic.config import Config
from sqlalchemy import insert, inspect, select, text
from sqlalchemy.exc import IntegrityError

from security_agent.sources.models import Source, SourceRun
from security_agent.sources.record_store import save_record_revision

from security_agent.db import create_sqlite_engine
from security_agent.migration_runner import upgrade_database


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
                ).scalar_one() == "0019_assessment_state_receipts"
    finally:
        engine.dispose()


def _valid_json_payload_of_size(size_bytes):
    prefix = '{"value":"'
    suffix = '"}'
    payload = prefix + "x" * (size_bytes - len(prefix) - len(suffix)) + suffix
    assert len(payload.encode("utf-8")) == size_bytes
    return payload


def _save_revision(engine, payload, external_record_id="large-record"):
    with engine.begin() as connection:
        source_id = connection.execute(
            select(Source.id).where(Source.code == "nvd")
        ).scalar_one()
        run_result = connection.execute(
            insert(SourceRun.__table__).values(
                source_id=source_id,
                started_at="2026-01-01T00:00:00Z",
                status="running",
            )
        )
        source_run_id = run_result.inserted_primary_key[0]
        result = save_record_revision(
            connection,
            source_id=source_id,
            source_run_id=source_run_id,
            external_record_id=external_record_id,
            payload_json=payload,
            observed_at="2026-01-02T00:00:00Z",
        )
        return result.revision_id


def _revision_trigger_names(engine):
    with engine.connect() as connection:
        return set(
            connection.execute(
                text(
                    "SELECT name FROM sqlite_master WHERE type='trigger' "
                    "AND name IN ('source_record_revision_no_update', "
                    "'source_record_revision_no_delete')"
                )
            ).scalars()
        )


def _assert_revision_is_immutable(engine, revision_id):
    with pytest.raises(IntegrityError, match="source record revisions are immutable"):
        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_record_revision SET payload_json = payload_json "
                    "WHERE id = :revision_id"
                ),
                {"revision_id": revision_id},
            )
    with pytest.raises(IntegrityError, match="source record revisions are immutable"):
        with engine.begin() as connection:
            connection.execute(
                text("DELETE FROM source_record_revision WHERE id = :revision_id"),
                {"revision_id": revision_id},
            )


def test_payload_limit_upgrade_and_downgrade_preserve_data_and_immutable_triggers(
    tmp_path,
):
    database_path = tmp_path / "payload-limit-roundtrip.sqlite3"
    _upgrade_to_revision(database_path, "0008_source_run_diagnostic_context")
    engine = create_sqlite_engine(database_path)
    try:
        revision_id = _save_revision(engine, '{"value":"before-upgrade"}')
    finally:
        engine.dispose()

    _upgrade_to_revision(database_path, "0009_source_record_payload_limit")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            payload = connection.execute(
                text("SELECT payload_json FROM source_record_revision WHERE id = :id"),
                {"id": revision_id},
            ).scalar_one()
            ddl = connection.execute(
                text(
                    "SELECT sql FROM sqlite_master WHERE type='table' "
                    "AND name='source_record_revision'"
                )
            ).scalar_one()
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == "0009_source_record_payload_limit"
        assert payload == '{"value":"before-upgrade"}'
        assert "2097152" in ddl
        assert _revision_trigger_names(engine) == {
            "source_record_revision_no_update",
            "source_record_revision_no_delete",
        }
        _assert_revision_is_immutable(engine, revision_id)
    finally:
        engine.dispose()

    _downgrade_to_revision(database_path, "0008_source_run_diagnostic_context")
    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            payload = connection.execute(
                text("SELECT payload_json FROM source_record_revision WHERE id = :id"),
                {"id": revision_id},
            ).scalar_one()
            ddl = connection.execute(
                text(
                    "SELECT sql FROM sqlite_master WHERE type='table' "
                    "AND name='source_record_revision'"
                )
            ).scalar_one()
            assert connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one() == "0008_source_run_diagnostic_context"
        assert payload == '{"value":"before-upgrade"}'
        assert "1048576" in ddl
        assert _revision_trigger_names(engine) == {
            "source_record_revision_no_update",
            "source_record_revision_no_delete",
        }
        _assert_revision_is_immutable(engine, revision_id)
        with pytest.raises(IntegrityError):
            _save_revision(engine, _valid_json_payload_of_size(1_048_577), "too-large")
    finally:
        engine.dispose()


def test_downgrade_with_oversized_record_fails_before_schema_or_data_changes(tmp_path):
    database_path = tmp_path / "payload-limit-safe-downgrade.sqlite3"
    _upgrade_to_revision(database_path, "0008_source_run_diagnostic_context")
    _upgrade_to_revision(database_path, "0009_source_record_payload_limit")
    engine = create_sqlite_engine(database_path)
    oversized_payload = _valid_json_payload_of_size(1_265_961)
    try:
        revision_id = _save_revision(engine, oversized_payload)
        triggers_before = _revision_trigger_names(engine)
    finally:
        engine.dispose()

    with pytest.raises(RuntimeError, match="exceed the 1 MiB payload limit"):
        _downgrade_to_revision(database_path, "0008_source_run_diagnostic_context")

    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            stored_payload = connection.execute(
                text("SELECT payload_json FROM source_record_revision WHERE id = :id"),
                {"id": revision_id},
            ).scalar_one()
            ddl = connection.execute(
                text(
                    "SELECT sql FROM sqlite_master WHERE type='table' "
                    "AND name='source_record_revision'"
                )
            ).scalar_one()
            version = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert stored_payload == oversized_payload
        assert len(stored_payload.encode("utf-8")) == 1_265_961
        assert "2097152" in ddl
        assert version == "0009_source_record_payload_limit"
        assert _revision_trigger_names(engine) == triggers_before == {
            "source_record_revision_no_update",
            "source_record_revision_no_delete",
        }
        _assert_revision_is_immutable(engine, revision_id)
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
