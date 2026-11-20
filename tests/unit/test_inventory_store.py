import pytest

pytest.importorskip("sqlalchemy")

from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.engine import Connection
from sqlalchemy.sql.dml import Insert

from security_agent.inventory.models import InventoryComponent, InventorySnapshot
from security_agent.inventory.store import (
    InventoryValidationError,
    get_current_inventory,
    get_inventory_history,
    set_nginx,
    set_os,
)


def test_os_and_nginx_updates_copy_forward_complete_state(inventory_engine):
    first_revision = set_os(
        inventory_engine,
        presence="present",
        distribution_name="test-linux",
        distribution_version="release-x",
        source_reference="operator notes",
    )
    second_revision = set_nginx(
        inventory_engine,
        presence="present",
        package_name="nginx",
        package_id=None,
        package_version="1.2.3-test1",
        installation_source="unknown",
        upstream_version="1.2.3",
        source_reference="package metadata",
    )

    current = get_current_inventory(inventory_engine)
    history = get_inventory_history(inventory_engine)

    assert (first_revision, second_revision) == (1, 2)
    assert current["is_complete"] is True
    assert {item["component_type"] for item in current["components"]} == {
        "operating_system",
        "nginx",
    }
    assert history[0]["revision"] == 2
    assert history[0]["components"][0]["source_type"] == "manual_cli"
    nginx = next(
        item
        for item in history[0]["components"]
        if item["component_type"] == "nginx"
    )
    assert nginx["source_reference"] == "package metadata"
    assert nginx["package_version"] == "1.2.3-test1"
    assert nginx["package_id"] is None
    assert nginx["installation_source"] == "unknown"
    assert nginx["upstream_version"] == "1.2.3"
    operating_system = next(
        item
        for item in history[1]["components"]
        if item["component_type"] == "operating_system"
    )
    assert operating_system["source_reference"] == "operator notes"


def test_identical_values_do_not_create_new_snapshot(inventory_engine):
    arguments = {
        "presence": "present",
        "distribution_name": "test-linux",
        "distribution_version": "release-x",
    }

    first_revision = set_os(inventory_engine, **arguments)
    repeated_revision = set_os(inventory_engine, **arguments)

    assert first_revision == repeated_revision == 1
    assert len(get_inventory_history(inventory_engine)) == 1


def test_sequential_updates_keep_revisions_monotonic_without_duplicates(
    inventory_engine,
):
    revisions = [
        set_os(
            inventory_engine,
            presence="present",
            distribution_name="test-linux",
            distribution_version="release-a",
        ),
        set_nginx(inventory_engine, presence="unknown"),
        set_os(
            inventory_engine,
            presence="present",
            distribution_name="test-linux",
            distribution_version="release-b",
        ),
        set_nginx(inventory_engine, presence="absent"),
        set_nginx(inventory_engine, presence="absent"),
    ]

    stored_revisions = [
        snapshot["revision"] for snapshot in get_inventory_history(inventory_engine)
    ]

    assert revisions == [1, 2, 3, 4, 4]
    assert stored_revisions == [4, 3, 2, 1]
    assert len(stored_revisions) == len(set(stored_revisions))


def test_failed_component_insert_rolls_back_partial_snapshot(
    inventory_engine, monkeypatch
):
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="test-linux",
        distribution_version="release-a",
        source_reference="initial record",
    )
    original_execute = Connection.execute

    def fail_component_insert(connection, statement, *args, **kwargs):
        if isinstance(statement, Insert) and statement.table.name == "inventory_component":
            raise RuntimeError("injected component insert failure")
        return original_execute(connection, statement, *args, **kwargs)

    monkeypatch.setattr(Connection, "execute", fail_component_insert)

    with pytest.raises(RuntimeError, match="injected component insert failure"):
        set_nginx(
            inventory_engine,
            presence="present",
            package_name="nginx",
            package_version="1.2.3-test1",
            installation_source="unknown",
        )

    history = get_inventory_history(inventory_engine)
    current = get_current_inventory(inventory_engine)

    assert [snapshot["revision"] for snapshot in history] == [1]
    assert current["is_complete"] is False
    assert current["components"] == [
        {
            "component_type": "operating_system",
            "presence_state": "present",
            "distribution_name": "test-linux",
            "distribution_version": "release-a",
            "package_name": None,
            "package_id": None,
            "package_version": None,
            "installation_source": None,
            "upstream_version": None,
            "source_type": "manual_cli",
            "source_reference": "initial record",
        }
    ]


def test_unknown_states_are_explicit_and_count_towards_snapshot_coverage(
    inventory_engine,
):
    set_os(inventory_engine, presence="unknown")
    set_nginx(inventory_engine, presence="unknown")

    current = get_current_inventory(inventory_engine)

    assert current["is_complete"] is True
    assert {item["presence_state"] for item in current["components"]} == {"unknown"}


def test_nginx_absence_is_distinct_from_unknown(inventory_engine):
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="test-linux",
        distribution_version="release-x",
    )
    set_nginx(inventory_engine, presence="absent")

    current = get_current_inventory(inventory_engine)
    nginx = next(item for item in current["components"] if item["component_type"] == "nginx")

    assert current["is_complete"] is True
    assert nginx["presence_state"] == "absent"
    assert nginx["package_name"] is None


def test_unknown_presence_rejects_component_values(inventory_engine):
    with pytest.raises(InventoryValidationError):
        set_nginx(
            inventory_engine,
            presence="unknown",
            package_name="nginx",
        )

    assert get_inventory_history(inventory_engine) == []


def test_previous_snapshots_and_components_cannot_be_updated_or_deleted(
    inventory_engine,
):
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="test-linux",
        distribution_version="release-x",
    )
    with inventory_engine.connect() as connection:
        snapshot_id = connection.execute(
            select(InventorySnapshot.id)
        ).scalar_one()

    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError) as exc_info:
            connection.execute(
                update(InventorySnapshot.__table__)
                .where(InventorySnapshot.id == snapshot_id)
                .values(revision=9)
            )
        assert "inventory snapshots are immutable" in str(exc_info.value.orig)

    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError) as exc_info:
            connection.execute(
                InventoryComponent.__table__.delete().where(
                    InventoryComponent.snapshot_id == snapshot_id
                )
            )
        assert "inventory components are immutable" in str(exc_info.value.orig)

    with inventory_engine.connect() as connection:
        component_id = connection.execute(
            select(InventoryComponent.id)
            .where(InventoryComponent.snapshot_id == snapshot_id)
        ).scalar_one()

    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError) as exc_info:
            connection.execute(
                update(InventoryComponent.__table__)
                .where(InventoryComponent.id == component_id)
                .values(source_reference="changed")
            )
        assert "inventory components are immutable" in str(exc_info.value.orig)

    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError) as exc_info:
            connection.execute(
                InventorySnapshot.__table__.delete().where(
                    InventorySnapshot.id == snapshot_id
                )
            )
        assert "inventory snapshots are immutable" in str(exc_info.value.orig)


def test_sqlite_foreign_keys_are_enabled(inventory_engine):
    with inventory_engine.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1


def test_database_rejects_present_os_without_required_values(inventory_engine):
    set_nginx(inventory_engine, presence="unknown")
    with inventory_engine.connect() as connection:
        snapshot_id = connection.execute(
            select(InventorySnapshot.id)
        ).scalar_one()

    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError):
            connection.execute(
                insert(InventoryComponent.__table__).values(
                    snapshot_id=snapshot_id,
                    component_type="operating_system",
                    presence_state="present",
                    source_type="manual_cli",
                )
            )
