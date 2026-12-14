import pytest

pytest.importorskip("sqlalchemy")

from sqlalchemy import event, insert, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.engine import Connection
from sqlalchemy.sql.dml import Insert

from security_agent.assessment.claim_evaluation import InventoryComponentRef
from security_agent.inventory.models import (
    InventoryComponent,
    InventorySnapshot,
    InventorySnapshotSeal,
)
from security_agent.inventory.store import (
    InventoryDraftExistsError,
    InventorySnapshotNotFoundError,
    InventorySnapshotNotSealedError,
    InventoryValidationError,
    get_current_inventory,
    get_inventory_history,
    get_sealed_inventory_snapshot,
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
            "distribution_codename": None,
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


def test_exact_sealed_snapshot_loader_preserves_component_provenance(inventory_engine):
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="test-linux",
        distribution_version="release-a",
    )
    set_nginx(inventory_engine, presence="unknown")
    with inventory_engine.connect() as connection:
        snapshot_id = connection.execute(
            select(InventorySnapshot.id).where(InventorySnapshot.revision == 2)
        ).scalar_one()

    loaded = get_sealed_inventory_snapshot(inventory_engine, snapshot_id)

    assert loaded["inventory_snapshot_id"] == snapshot_id
    assert loaded["sealed_at"]
    assert len(loaded["components"]) == 2
    assert all(
        item["inventory_snapshot_id"] == snapshot_id
        and isinstance(item["component_id"], int)
        for item in loaded["components"]
    )
    component_row = loaded["components"][0]
    component_ref = InventoryComponentRef(
        component_id=component_row["component_id"],
        component_type=component_row["component_type"],
        is_virtual=False,
        inventory_snapshot_id=component_row["inventory_snapshot_id"],
    )
    assert component_ref.inventory_snapshot_id == loaded["inventory_snapshot_id"]


def test_exact_sealed_snapshot_loader_can_load_history_after_newer_revision(
    inventory_engine,
):
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="test-linux",
        distribution_version="release-a",
    )
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="test-linux",
        distribution_version="release-b",
    )
    with inventory_engine.connect() as connection:
        old_snapshot_id = connection.execute(
            select(InventorySnapshot.id).where(InventorySnapshot.revision == 1)
        ).scalar_one()

    historical = get_sealed_inventory_snapshot(inventory_engine, old_snapshot_id)
    current = get_current_inventory(inventory_engine)

    assert historical["inventory_snapshot_id"] == old_snapshot_id
    assert historical["revision"] == 1
    assert historical["components"][0]["distribution_version"] == "release-a"
    assert current["revision"] == 2


def test_exact_sealed_snapshot_loader_rejects_missing_and_unsealed_snapshots(
    inventory_engine,
):
    with pytest.raises(InventorySnapshotNotFoundError):
        get_sealed_inventory_snapshot(inventory_engine, 999)

    set_os(inventory_engine, presence="unknown")
    with inventory_engine.begin() as connection:
        asset_id = connection.execute(
            select(InventorySnapshot.asset_id).limit(1)
        ).scalar_one()
        draft_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "VALUES (:asset_id, 2, 'draft') RETURNING id"
            ),
            {"asset_id": asset_id},
        ).scalar_one()

    with pytest.raises(InventorySnapshotNotSealedError):
        get_sealed_inventory_snapshot(inventory_engine, draft_id)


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


def test_seals_are_immutable_and_replace_is_rejected(inventory_engine):
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="test-linux",
        distribution_version="release-x",
    )
    with inventory_engine.connect() as connection:
        snapshot_id = connection.execute(select(InventorySnapshot.id)).scalar_one()

    with inventory_engine.begin() as connection:
        for statement in (
            text("INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) "
                 "VALUES (:id, 'replacement')"),
            text("INSERT OR REPLACE INTO inventory_snapshot_seal (snapshot_id, sealed_at) "
                 "VALUES (:id, 'replacement')"),
            text("UPDATE inventory_snapshot_seal SET sealed_at = 'replacement' "
                 "WHERE snapshot_id = :id"),
            text("DELETE FROM inventory_snapshot_seal WHERE snapshot_id = :id"),
        ):
            with pytest.raises(IntegrityError):
                connection.execute(statement, {"id": snapshot_id})


def test_component_insert_requires_unsealed_snapshot_and_replace_is_blocked(
    inventory_engine,
):
    set_os(
        inventory_engine,
        presence="unknown",
    )
    set_nginx(inventory_engine, presence="unknown")
    with inventory_engine.begin() as connection:
        sealed_snapshot_id = connection.execute(
            select(InventorySnapshot.id)
            .order_by(InventorySnapshot.revision.desc())
            .limit(1)
        ).scalar_one()
        component_id = connection.execute(
            select(InventoryComponent.id).where(
                InventoryComponent.snapshot_id == sealed_snapshot_id
            ).where(InventoryComponent.component_type == "operating_system")
        ).scalar_one()
        asset_id = connection.execute(
            text("SELECT asset_id FROM inventory_snapshot WHERE id = :id"),
            {"id": sealed_snapshot_id},
        ).scalar_one()
        draft_snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "VALUES (:asset_id, 3, 'draft') RETURNING id"
            ),
            {"asset_id": asset_id},
        ).scalar_one()

        allowed = {
            "snapshot_id": draft_snapshot_id,
            "component_type": "operating_system",
            "presence_state": "unknown",
            "source_type": "manual_cli",
        }
        connection.execute(
            text("INSERT INTO inventory_component "
                 "(snapshot_id, component_type, presence_state, source_type) "
                 "VALUES (:snapshot_id, :component_type, :presence_state, :source_type)"),
            allowed,
        )

        with pytest.raises(IntegrityError):
            connection.execute(
                text("INSERT INTO inventory_component "
                     "(snapshot_id, component_type, presence_state, source_type) "
                     "VALUES (:snapshot_id, 'nginx', 'unknown', 'manual_cli')"),
                {"snapshot_id": sealed_snapshot_id},
            )
        with pytest.raises(IntegrityError):
            connection.execute(
                text("INSERT OR REPLACE INTO inventory_component "
                     "(id, snapshot_id, component_type, presence_state, source_type) "
                     "VALUES (:id, :snapshot_id, 'nginx', 'unknown', 'manual_cli')"),
                {"id": component_id, "snapshot_id": draft_snapshot_id},
            )
        with pytest.raises(IntegrityError):
            connection.execute(
                text("INSERT OR REPLACE INTO inventory_component "
                     "(snapshot_id, component_type, presence_state, source_type) "
                     "VALUES (:snapshot_id, 'operating_system', 'unknown', 'manual_cli')"),
                {"snapshot_id": sealed_snapshot_id},
            )


def test_snapshot_replace_is_blocked_by_seal_foreign_key(inventory_engine):
    set_os(inventory_engine, presence="unknown")
    with inventory_engine.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
        snapshot = connection.execute(
            select(
                InventorySnapshot.id,
                InventorySnapshot.asset_id,
                InventorySnapshot.revision,
            )
        ).one()

    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError):
            connection.execute(
                text("INSERT OR REPLACE INTO inventory_snapshot "
                     "(id, asset_id, revision, created_at) "
                     "VALUES (:id, :asset_id, :revision, 'replacement')"),
                dict(snapshot._mapping),
            )


def test_reads_exclude_drafts_and_writes_abort_without_using_them(inventory_engine):
    set_os(inventory_engine, presence="unknown")
    with inventory_engine.begin() as connection:
        asset_id = connection.execute(
            text("SELECT id FROM inventory_asset WHERE asset_key = 'default'")
        ).scalar_one()
        connection.execute(
            text("INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                 "VALUES (:asset_id, 2, 'draft')"),
            {"asset_id": asset_id},
        )
        connection.execute(
            text("INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                 "VALUES (:asset_id, 3, 'sealed')"),
            {"asset_id": asset_id},
        )
        sealed_id = connection.execute(
            text("SELECT id FROM inventory_snapshot WHERE revision = 3")
        ).scalar_one()
        connection.execute(
            insert(InventorySnapshotSeal.__table__).values(
                snapshot_id=sealed_id, sealed_at="sealed"
            )
        )

    assert get_current_inventory(inventory_engine)["revision"] == 3
    assert [item["revision"] for item in get_inventory_history(inventory_engine)] == [3, 1]

    with pytest.raises(InventoryDraftExistsError) as exc_info:
        set_nginx(inventory_engine, presence="unknown")
    assert exc_info.value.asset_identifier == "default"
    assert exc_info.value.draft_revision == 2
    assert [item["revision"] for item in get_inventory_history(inventory_engine)] == [3, 1]
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT revision FROM inventory_snapshot WHERE revision = 2")
        ).scalar_one() == 2
        assert connection.execute(
            text("SELECT count(*) FROM inventory_snapshot_seal WHERE snapshot_id = "
                 "(SELECT id FROM inventory_snapshot WHERE revision = 2)")
        ).scalar_one() == 0


def test_multiple_drafts_report_minimum_and_draft_components_are_not_copied(
    inventory_engine,
):
    set_os(inventory_engine, presence="unknown")
    with inventory_engine.begin() as connection:
        asset_id = connection.execute(
            text("SELECT id FROM inventory_asset WHERE asset_key = 'default'")
        ).scalar_one()
        for revision in (3, 2):
            snapshot_id = connection.execute(
                text("INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                     "VALUES (:asset_id, :revision, 'draft') RETURNING id"),
                {"asset_id": asset_id, "revision": revision},
            ).scalar_one()
            connection.execute(
                text("INSERT INTO inventory_component "
                     "(snapshot_id, component_type, presence_state, source_type) "
                     "VALUES (:snapshot_id, 'nginx', 'unknown', 'draft')"),
                {"snapshot_id": snapshot_id},
            )

    with pytest.raises(InventoryDraftExistsError) as exc_info:
        set_nginx(inventory_engine, presence="unknown")
    assert exc_info.value.draft_revision == 2
    history = get_inventory_history(inventory_engine)
    assert [item["revision"] for item in history] == [1]
    assert {item["component_type"] for item in history[0]["components"]} == {
        "operating_system"
    }
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT count(*) FROM inventory_snapshot WHERE revision IN (2, 3)")
        ).scalar_one() == 2
        assert connection.execute(
            text("SELECT count(*) FROM inventory_component WHERE source_type = 'draft'")
        ).scalar_one() == 2
        assert connection.execute(
            text("SELECT count(*) FROM inventory_snapshot_seal "
                 "WHERE snapshot_id IN (SELECT id FROM inventory_snapshot "
                 "WHERE revision IN (2, 3))")
        ).scalar_one() == 0


def test_seal_insert_failure_rolls_back_the_entire_revision(inventory_engine, monkeypatch):
    from sqlalchemy.engine import Connection
    from sqlalchemy.sql.dml import Insert

    original_execute = Connection.execute

    def fail_seal_insert(connection, statement, *args, **kwargs):
        if isinstance(statement, Insert) and statement.table.name == "inventory_snapshot_seal":
            raise RuntimeError("injected seal insert failure")
        return original_execute(connection, statement, *args, **kwargs)

    monkeypatch.setattr(Connection, "execute", fail_seal_insert)

    with pytest.raises(RuntimeError, match="injected seal insert failure"):
        set_os(inventory_engine, presence="unknown")

    with inventory_engine.connect() as connection:
        assert connection.execute(select(InventorySnapshot.id)).all() == []
        assert connection.execute(select(InventoryComponent.id)).all() == []
        assert connection.execute(select(InventorySnapshotSeal.snapshot_id)).all() == []


def test_snapshot_components_and_seal_share_connection_and_transaction(inventory_engine):
    statements = []

    def record_inventory_write(connection, cursor, statement, parameters, context, executemany):
        normalized = statement.lstrip().lower()
        if normalized.startswith(
            (
                "begin immediate",
                "insert into inventory_snapshot ",
                "insert into inventory_component ",
                "insert into inventory_snapshot_seal ",
            )
        ):
            statements.append((id(connection), normalized.split()[0:4]))

    event.listen(inventory_engine, "before_cursor_execute", record_inventory_write)
    try:
        set_os(inventory_engine, presence="unknown")
        set_nginx(inventory_engine, presence="unknown")
        statements.clear()
        set_os(
            inventory_engine,
            presence="present",
            distribution_name="test-linux",
            distribution_version="release-x",
        )
    finally:
        event.remove(inventory_engine, "before_cursor_execute", record_inventory_write)

    assert len({connection_id for connection_id, _ in statements}) == 1
    assert [parts[:3] for _, parts in statements] == [
        ["begin", "immediate"],
        ["insert", "into", "inventory_snapshot"],
        ["insert", "into", "inventory_component"],
        ["insert", "into", "inventory_component"],
        ["insert", "into", "inventory_snapshot_seal"],
    ]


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


# ---------------------------------------------------------------------------
# Distribution codename (migration 0016): optional, OS-only, copy-forward safe
# ---------------------------------------------------------------------------


def _latest_os_component(engine):
    current = get_current_inventory(engine)
    return next(
        item
        for item in current["components"]
        if item["component_type"] == "operating_system"
    )


def test_os_codename_is_optional_and_preserved_by_readers(inventory_engine):
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="Ubuntu",
        distribution_version="26.04",
        distribution_codename="resolute",
    )
    set_nginx(inventory_engine, presence="unknown")

    os_component = _latest_os_component(inventory_engine)
    assert os_component["distribution_codename"] == "resolute"

    history = get_inventory_history(inventory_engine)
    history_os = next(
        item
        for item in history[0]["components"]
        if item["component_type"] == "operating_system"
    )
    assert history_os["distribution_codename"] == "resolute"

    with inventory_engine.connect() as connection:
        snapshot_id = connection.execute(
            select(InventorySnapshot.id)
            .order_by(InventorySnapshot.revision.desc())
            .limit(1)
        ).scalar_one()
    loaded = get_sealed_inventory_snapshot(inventory_engine, snapshot_id)
    loaded_os = next(
        item
        for item in loaded["components"]
        if item["component_type"] == "operating_system"
    )
    assert loaded_os["distribution_codename"] == "resolute"


def test_os_without_codename_stores_null(inventory_engine):
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="test-linux",
        distribution_version="release-x",
    )

    current = get_current_inventory(inventory_engine)

    assert all(
        item["distribution_codename"] is None for item in current["components"]
    )


def test_identical_codename_does_not_create_new_snapshot(inventory_engine):
    arguments = {
        "presence": "present",
        "distribution_name": "Ubuntu",
        "distribution_version": "26.04",
        "distribution_codename": "resolute",
    }

    first_revision = set_os(inventory_engine, **arguments)
    repeated_revision = set_os(inventory_engine, **arguments)

    assert first_revision == repeated_revision == 1
    assert len(get_inventory_history(inventory_engine)) == 1


def test_codename_change_creates_new_revision_and_history_keeps_old_value(
    inventory_engine,
):
    base = {
        "presence": "present",
        "distribution_name": "Ubuntu",
        "distribution_version": "26.04",
    }
    set_os(inventory_engine, distribution_codename="resolute", **base)
    second_revision = set_os(
        inventory_engine, distribution_codename="next-release", **base
    )

    assert second_revision == 2
    history = get_inventory_history(inventory_engine)
    assert [snapshot["revision"] for snapshot in history] == [2, 1]
    codenames = [
        next(
            item
            for item in snapshot["components"]
            if item["component_type"] == "operating_system"
        )["distribution_codename"]
        for snapshot in history
    ]
    assert codenames == ["next-release", "resolute"]


def test_codename_copies_forward_with_unrelated_updates(inventory_engine):
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="Ubuntu",
        distribution_version="26.04",
        distribution_codename="resolute",
    )
    second_revision = set_nginx(
        inventory_engine,
        presence="present",
        package_name="nginx",
        package_version="1.2.3-test1",
        installation_source="apt",
    )

    assert second_revision == 2
    current = get_current_inventory(inventory_engine)
    assert current["revision"] == 2
    assert _latest_os_component(inventory_engine)["distribution_codename"] == (
        "resolute"
    )


def test_unknown_os_presence_rejects_codename(inventory_engine):
    with pytest.raises(InventoryValidationError):
        set_os(
            inventory_engine,
            presence="unknown",
            distribution_codename="resolute",
        )

    assert get_inventory_history(inventory_engine) == []


def test_blank_codename_is_rejected(inventory_engine):
    with pytest.raises(InventoryValidationError):
        set_os(
            inventory_engine,
            presence="present",
            distribution_name="Ubuntu",
            distribution_version="26.04",
            distribution_codename="   ",
        )

    assert get_inventory_history(inventory_engine) == []


def test_nginx_entries_never_carry_a_codename(inventory_engine):
    with pytest.raises(TypeError):
        set_nginx(inventory_engine, presence="unknown", distribution_codename="x")

    set_nginx(
        inventory_engine,
        presence="present",
        package_name="nginx",
        package_version="1.2.3-test1",
        installation_source="apt",
    )

    current = get_current_inventory(inventory_engine)
    nginx = next(
        item
        for item in current["components"]
        if item["component_type"] == "nginx"
    )
    assert nginx["distribution_codename"] is None


def test_source_type_defaults_to_manual_cli_for_existing_callers(inventory_engine):
    set_os(
        inventory_engine,
        presence="present",
        distribution_name="Ubuntu",
        distribution_version="24.04",
    )
    set_nginx(inventory_engine, presence="unknown")

    current = get_current_inventory(inventory_engine)

    assert {
        component["source_type"] for component in current["components"]
    } == {"manual_cli"}


def test_custom_source_type_is_recorded_and_read_back(inventory_engine):
    revision = set_os(
        inventory_engine,
        presence="present",
        distribution_name="ubuntu",
        distribution_version="26.04",
        distribution_codename="resolute",
        source_reference="discovery:v1:os_release",
        source_type="discovery",
    )
    set_nginx(
        inventory_engine,
        presence="present",
        package_name="nginx",
        package_version="1.24.0-2ubuntu7",
        installation_source="dpkg",
        source_type="discovery",
    )

    assert revision == 1
    current = get_current_inventory(inventory_engine)
    assert {
        component["source_type"] for component in current["components"]
    } == {"discovery"}
    os_component = next(
        component
        for component in current["components"]
        if component["component_type"] == "operating_system"
    )
    assert os_component["source_reference"] == "discovery:v1:os_release"


def test_blank_source_type_is_rejected(inventory_engine):
    with pytest.raises(InventoryValidationError, match="source_type"):
        set_os(inventory_engine, presence="unknown", source_type="   ")

    with pytest.raises(InventoryValidationError, match="source_type"):
        set_nginx(inventory_engine, presence="unknown", source_type="")
