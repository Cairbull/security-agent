"""Assessment state version trigger semantics (migration 0019).

Verifies the AFTER-trigger contract on a fully migrated temporary database:
owner inserts create version 1, updates increment, deletes remove the token
(row-id reuse can never inherit history), child events bump the parent owner,
ownership changes bump the old and the new owner, and missing version rows
abort the statement (fail closed).
"""

from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError


ROOT = Path(__file__).parents[2]
NOW = "2026-01-02T03:04:05.123456Z"
NOW2 = "2026-01-03T04:05:06.123456Z"


def _upgrade(database_path):
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location", str(ROOT / "src" / "security_agent" / "migrations")
    )
    config.attributes["database_path"] = str(database_path.resolve())
    command.upgrade(config, "head")


def _seed(engine):
    with engine.begin() as connection:
        snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "SELECT id, 200, :now FROM inventory_asset WHERE asset_key = 'default' "
                "RETURNING id"
            ),
            {"now": NOW},
        ).scalar_one()
        connection.execute(
            text(
                "INSERT INTO inventory_component "
                "(snapshot_id, component_type, presence_state, package_name, package_id, "
                "package_version, installation_source, source_type, source_reference) "
                "VALUES (:snapshot, 'nginx', 'present', 'nginx', 'nginx', '1.2.3', "
                "'apt', 'manual_test', 'test://inventory')"
            ),
            {"snapshot": snapshot_id},
        )
        connection.execute(
            text(
                "INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) "
                "VALUES (:snapshot, :now)"
            ),
            {"snapshot": snapshot_id, "now": NOW},
        )
        vulnerability_id = connection.execute(
            text(
                "INSERT INTO vulnerability (created_at, updated_at) "
                "VALUES (:now, :now) RETURNING id"
            ),
            {"now": NOW},
        ).scalar_one()
        other_vulnerability_id = connection.execute(
            text(
                "INSERT INTO vulnerability (created_at, updated_at) "
                "VALUES (:now, :now) RETURNING id"
            ),
            {"now": NOW},
        ).scalar_one()
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'nvd'")
        ).scalar_one()
        run_id = connection.execute(
            text(
                "INSERT INTO source_run (source_id, started_at, finished_at, status) "
                "VALUES (:source, :now, :now, 'succeeded') RETURNING id"
            ),
            {"source": source_id, "now": NOW},
        ).scalar_one()
        source_record_id = connection.execute(
            text(
                "INSERT INTO source_record (source_id, external_record_id, created_at) "
                "VALUES (:source, 'ext-trigger-1', :now) RETURNING id"
            ),
            {"source": source_id, "now": NOW},
        ).scalar_one()
        revision_id = connection.execute(
            text(
                "INSERT INTO source_record_revision "
                "(source_record_id, source_run_id, source_id, revision_number, content_hash, "
                "hash_scheme, payload_json, observed_at) "
                "VALUES (:record, :run, :source, 1, :hash, 'json-canonical-v1', :payload, :now) "
                "RETURNING id"
            ),
            {
                "record": source_record_id,
                "run": run_id,
                "source": source_id,
                "hash": "d" * 64,
                "payload": '{"id":1}',
                "now": NOW,
            },
        ).scalar_one()
        identifier_id = connection.execute(
            text(
                "INSERT INTO vulnerability_identifier "
                "(vulnerability_id, namespace, value, created_at) "
                "VALUES (:vulnerability, 'cve', 'CVE-2026-60100', :now) RETURNING id"
            ),
            {"vulnerability": vulnerability_id, "now": NOW},
        ).scalar_one()
        correlation_id = connection.execute(
            text(
                "INSERT INTO vulnerability_source_record "
                "(vulnerability_id, source_record_id, source_record_revision_id, "
                "vulnerability_identifier_id, created_at) "
                "VALUES (:vulnerability, :record, :revision, :identifier, :now) "
                "RETURNING id"
            ),
            {
                "vulnerability": vulnerability_id,
                "record": source_record_id,
                "revision": revision_id,
                "identifier": identifier_id,
                "now": NOW,
            },
        ).scalar_one()
        extraction_id = connection.execute(
            text(
                "INSERT INTO affected_product_extraction "
                "(source_record_id, source_record_revision_id, extractor_code, "
                "extractor_version, status, claims_count, completed_at, created_at) "
                "VALUES (:record, :revision, 'ubuntu-oval-affected-products', '1', "
                "'completed', 1, :now, :now) RETURNING id"
            ),
            {"record": source_record_id, "revision": revision_id, "now": NOW},
        ).scalar_one()
        claim_id = connection.execute(
            text(
                "INSERT INTO affected_product_claim "
                "(vulnerability_id, source_record_id, source_record_revision_id, "
                "extraction_id, vendor, product, vulnerable, cpe_2_3, ecosystem, "
                "package_identifier, version_scheme, version_expression, lower_version, "
                "lower_inclusive, upper_version, upper_inclusive, fixed_versions, "
                "parser_status, source_locator, configuration_context, created_at) "
                "VALUES (:vulnerability, :record, :revision, :extraction, 'Canonical', "
                "'nginx', 1, NULL, 'ubuntu:26.04', NULL, 'dpkg', NULL, NULL, NULL, "
                "'1.0.0', 0, NULL, 'parsed', '/packages/0', '{\"source\":\"ubuntu_oval\"}', "
                ":now) RETURNING id"
            ),
            {
                "vulnerability": vulnerability_id,
                "record": source_record_id,
                "revision": revision_id,
                "extraction": extraction_id,
                "now": NOW,
            },
        ).scalar_one()
    return {
        "snapshot_id": snapshot_id,
        "vulnerability_id": vulnerability_id,
        "other_vulnerability_id": other_vulnerability_id,
        "source_id": source_id,
        "source_record_id": source_record_id,
        "revision_id": revision_id,
        "identifier_id": identifier_id,
        "correlation_id": correlation_id,
        "extraction_id": extraction_id,
        "claim_id": claim_id,
    }


def _version(engine, owner_type, owner_id):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT version FROM assessment_state_version "
                "WHERE owner_type = :owner_type AND owner_id = :owner_id"
            ),
            {"owner_type": owner_type, "owner_id": owner_id},
        ).scalar_one_or_none()


def _count(engine, table, **filters):
    clause = "SELECT COUNT(*) FROM {}".format(table)
    params = {}
    if filters:
        clause += " WHERE " + " AND ".join(
            "{} = :{}".format(column, column) for column in filters
        )
        params = dict(filters)
    with engine.connect() as connection:
        return connection.execute(text(clause), params).scalar_one()


def test_owner_insert_creates_version_one_update_increments_and_delete_removes(tmp_path):
    database = tmp_path / "state-triggers-owner.sqlite3"
    _upgrade(database)
    engine = create_engine("sqlite:///{}".format(database))
    try:
        seeded = _seed(engine)
        # The migration backfilled the pre-existing owners at version 1; the
        # seed's identifier and correlation inserts bumped this vulnerability
        # twice.
        assert _version(engine, "vulnerability", seeded["vulnerability_id"]) == 3

        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE vulnerability SET updated_at = :now WHERE id = :id"
                ),
                {"now": NOW2, "id": seeded["vulnerability_id"]},
            )
        assert (
            _version(engine, "vulnerability", seeded["vulnerability_id"]) == 4
        )

        # Delete removes the token; re-creating the same row id starts at 1
        # again, so a reused id can never inherit history.
        with engine.begin() as connection:
            connection.execute(
                text("DELETE FROM vulnerability WHERE id = :id"),
                {"id": seeded["other_vulnerability_id"]},
            )
        assert _version(engine, "vulnerability", seeded["other_vulnerability_id"]) is None

        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO vulnerability (id, created_at, updated_at) "
                    "VALUES (:id, :now, :now)"
                ),
                {"id": seeded["other_vulnerability_id"], "now": NOW},
            )
        assert (
            _version(engine, "vulnerability", seeded["other_vulnerability_id"]) == 1
        )
    finally:
        engine.dispose()


def test_child_inserts_bump_their_parent_owner(tmp_path):
    database = tmp_path / "state-triggers-children.sqlite3"
    _upgrade(database)
    engine = create_engine("sqlite:///{}".format(database))
    try:
        seeded = _seed(engine)
        # Baseline after _seed: asset=2 (snapshot), snapshot=3 (component+seal),
        # source=2 (record), source_record=4 (revision+extraction+claim),
        # vulnerability=3 (identifier+correlation).
        assert _version(engine, "inventory_asset", 1) == 2
        assert _version(engine, "inventory_snapshot", seeded["snapshot_id"]) == 3
        assert _version(engine, "source", seeded["source_id"]) == 2
        assert _version(engine, "source_record", seeded["source_record_id"]) == 4
        assert _version(engine, "vulnerability", seeded["vulnerability_id"]) == 3

        # A new snapshot bumps its inventory_asset and creates its own version.
        with engine.begin() as connection:
            new_snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 201, :now FROM inventory_asset WHERE asset_key = 'default' "
                    "RETURNING id"
                ),
                {"now": NOW},
            ).scalar_one()
            connection.execute(
                text(
                    "INSERT INTO inventory_component "
                    "(snapshot_id, component_type, presence_state, package_name, package_id, "
                    "package_version, installation_source, source_type, source_reference) "
                    "VALUES (:snapshot, 'nginx', 'present', 'nginx', 'nginx', '1.2.4', "
                    "'apt', 'manual_test', 'test://inventory')"
                ),
                {"snapshot": new_snapshot_id},
            )
            connection.execute(
                text(
                    "INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) "
                    "VALUES (:snapshot, :now)"
                ),
                {"snapshot": new_snapshot_id, "now": NOW},
            )
        assert _version(engine, "inventory_asset", 1) == 3
        assert _version(engine, "inventory_snapshot", new_snapshot_id) == 3

        # A new source record bumps its source and creates its own version.
        with engine.begin() as connection:
            new_record_id = connection.execute(
                text(
                    "INSERT INTO source_record (source_id, external_record_id, created_at) "
                    "VALUES (:source, 'ext-trigger-2', :now) RETURNING id"
                ),
                {"source": seeded["source_id"], "now": NOW},
            ).scalar_one()
        assert _version(engine, "source", seeded["source_id"]) == 3
        assert _version(engine, "source_record", new_record_id) == 1

        # Revision/extraction/claim each bump their source_record.
        with engine.begin() as connection:
            new_revision_id = connection.execute(
                text(
                    "INSERT INTO source_record_revision "
                    "(source_record_id, source_run_id, source_id, revision_number, "
                    "content_hash, hash_scheme, payload_json, observed_at) "
                    "VALUES (:record, :run, :source, 1, :hash, 'json-canonical-v1', "
                    ":payload, :now) RETURNING id"
                ),
                {
                    "record": new_record_id,
                    "run": 1,
                    "source": seeded["source_id"],
                    "hash": "e" * 64,
                    "payload": '{"id":2}',
                    "now": NOW,
                },
            ).scalar_one()
        assert _version(engine, "source_record", new_record_id) == 2

        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO affected_product_extraction "
                    "(source_record_id, source_record_revision_id, extractor_code, "
                    "extractor_version, status, claims_count, completed_at, created_at) "
                    "VALUES (:record, :revision, 'ubuntu-oval-affected-products', '1', "
                    "'completed', 0, :now, :now)"
                ),
                {"record": new_record_id, "revision": new_revision_id, "now": NOW},
            )
        assert _version(engine, "source_record", new_record_id) == 3

        # Identifier and correlation inserts bump their vulnerability.
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO vulnerability_identifier "
                    "(vulnerability_id, namespace, value, created_at) "
                    "VALUES (:vulnerability, 'cve', 'CVE-2026-60101', :now)"
                ),
                {"vulnerability": seeded["vulnerability_id"], "now": NOW},
            )
        assert _version(engine, "vulnerability", seeded["vulnerability_id"]) == 4
    finally:
        engine.dispose()


def test_ownership_change_bumps_old_and_new_owner(tmp_path):
    database = tmp_path / "state-triggers-ownership.sqlite3"
    _upgrade(database)
    engine = create_engine("sqlite:///{}".format(database))
    try:
        seeded = _seed(engine)
        # The correlation's composite FK pins the identifier to its original
        # vulnerability, so drop it first (the delete bumps the old owner).
        with engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM vulnerability_source_record WHERE id = :correlation"
                ),
                {"correlation": seeded["correlation_id"]},
            )
        old_version = _version(engine, "vulnerability", seeded["vulnerability_id"])
        new_version = _version(engine, "vulnerability", seeded["other_vulnerability_id"])

        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE vulnerability_identifier SET vulnerability_id = :target "
                    "WHERE id = :identifier"
                ),
                {
                    "target": seeded["other_vulnerability_id"],
                    "identifier": seeded["identifier_id"],
                },
            )

        assert _version(engine, "vulnerability", seeded["vulnerability_id"]) == old_version + 1
        assert _version(engine, "vulnerability", seeded["other_vulnerability_id"]) == new_version + 1

        # Identifier deletes bump the owner the row still belongs to. (The
        # correlation's composite FK pins it to its identifier's vulnerability,
        # so a correlation cannot be moved independently; its update branch
        # stays defensive.)
        current = _version(engine, "vulnerability", seeded["other_vulnerability_id"])
        with engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM vulnerability_identifier WHERE id = :identifier"
                ),
                {"identifier": seeded["identifier_id"]},
            )
        assert (
            _version(engine, "vulnerability", seeded["other_vulnerability_id"])
            == current + 1
        )
    finally:
        engine.dispose()


def test_source_record_update_and_delete_touch_owner_and_parent(tmp_path):
    database = tmp_path / "state-triggers-record.sqlite3"
    _upgrade(database)
    engine = create_engine("sqlite:///{}".format(database))
    try:
        seeded = _seed(engine)
        record_version = _version(engine, "source_record", seeded["source_record_id"])
        source_version = _version(engine, "source", seeded["source_id"])

        # created_at is the only mutable column (identity columns are guarded);
        # an update still bumps both the record and its source.
        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_record SET created_at = :now WHERE id = :id"
                ),
                {"now": NOW2, "id": seeded["source_record_id"]},
            )
        assert (
            _version(engine, "source_record", seeded["source_record_id"])
            == record_version + 1
        )
        assert _version(engine, "source", seeded["source_id"]) == source_version + 1

        # A bare record can be deleted: its token is removed and the source bumps.
        with engine.begin() as connection:
            bare_record_id = connection.execute(
                text(
                    "INSERT INTO source_record (source_id, external_record_id, created_at) "
                    "VALUES (:source, 'ext-trigger-bare', :now) RETURNING id"
                ),
                {"source": seeded["source_id"], "now": NOW},
            ).scalar_one()
        source_version = _version(engine, "source", seeded["source_id"])
        with engine.begin() as connection:
            connection.execute(
                text("DELETE FROM source_record WHERE id = :id"),
                {"id": bare_record_id},
            )
        assert _version(engine, "source_record", bare_record_id) is None
        assert _version(engine, "source", seeded["source_id"]) == source_version + 1
    finally:
        engine.dispose()


def test_missing_version_row_aborts_the_statement(tmp_path):
    database = tmp_path / "state-triggers-abort.sqlite3"
    _upgrade(database)
    engine = create_engine("sqlite:///{}".format(database))
    try:
        seeded = _seed(engine)

        with engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM assessment_state_version "
                    "WHERE owner_type = 'vulnerability' AND owner_id = :id"
                ),
                {"id": seeded["vulnerability_id"]},
            )

        with pytest.raises(IntegrityError, match="missing assessment state version"):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "INSERT INTO vulnerability_identifier "
                        "(vulnerability_id, namespace, value, created_at) "
                        "VALUES (:vulnerability, 'cve', 'CVE-2026-60102', :now)"
                    ),
                    {"vulnerability": seeded["vulnerability_id"], "now": NOW},
                )

        # The aborted statement left no identifier row behind.
        assert (
            _count(
                engine,
                "vulnerability_identifier",
                vulnerability_id=seeded["vulnerability_id"],
            )
            == 1
        )

        # Owner updates fail closed the same way.
        with pytest.raises(IntegrityError, match="missing assessment state version"):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "UPDATE vulnerability SET updated_at = :now WHERE id = :id"
                    ),
                    {"now": NOW2, "id": seeded["vulnerability_id"]},
                )

        # Child inserts into a source with no version row abort too.
        with engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM assessment_state_version "
                    "WHERE owner_type = 'source' AND owner_id = :id"
                ),
                {"id": seeded["source_id"]},
            )
        with pytest.raises(IntegrityError, match="missing assessment state version"):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "INSERT INTO source_record "
                        "(source_id, external_record_id, created_at) "
                        "VALUES (:source, 'ext-trigger-abort', :now)"
                    ),
                    {"source": seeded["source_id"], "now": NOW},
                )
    finally:
        engine.dispose()