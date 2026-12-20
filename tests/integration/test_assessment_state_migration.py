"""Migration 0019: Assessment state versions and state receipts.

Covers the schema, trigger set, backfill of pre-existing owners, receipt
guard triggers and the downgrade refusal while receipts exist.
"""

from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError


ROOT = Path(__file__).parents[2]
PREVIOUS_REVISION = "0018_sync_recovery_audit"
NEW_REVISION = "0019_assessment_state_receipts"
NOW = "2026-01-02T03:04:05.123456Z"

STATE_TRIGGER_NAMES = frozenset(
    {
        "astate_inventory_asset_insert",
        "astate_inventory_asset_update",
        "astate_inventory_asset_delete",
        "astate_inventory_snapshot_insert",
        "astate_inventory_component_insert",
        "astate_inventory_snapshot_seal_insert",
        "astate_source_insert",
        "astate_source_update",
        "astate_source_delete",
        "astate_source_record_insert",
        "astate_source_record_update",
        "astate_source_record_delete",
        "astate_source_record_revision_insert",
        "astate_affected_product_extraction_insert",
        "astate_affected_product_claim_insert",
        "astate_vulnerability_insert",
        "astate_vulnerability_update",
        "astate_vulnerability_delete",
        "astate_vulnerability_identifier_insert",
        "astate_vulnerability_identifier_update",
        "astate_vulnerability_identifier_delete",
        "astate_vulnerability_source_record_insert",
        "astate_vulnerability_source_record_update",
        "astate_vulnerability_source_record_delete",
        "assessment_state_receipt_scope_consistent",
        "assessment_state_receipt_no_update",
        "assessment_state_receipt_no_delete",
    }
)


def _config(database_path):
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location", str(ROOT / "src" / "security_agent" / "migrations")
    )
    config.attributes["database_path"] = str(database_path.resolve())
    return config


def _upgrade(database_path, revision="head"):
    command.upgrade(_config(database_path), revision)


def _downgrade(database_path, revision=PREVIOUS_REVISION):
    command.downgrade(_config(database_path), revision)


def _engine(database_path):
    return create_engine("sqlite:///{}".format(database_path))


def _trigger_names(engine):
    with engine.connect() as connection:
        return {
            row[0]
            for row in connection.execute(
                text("SELECT name FROM sqlite_master WHERE type = 'trigger'")
            )
        }


def _seed_owners(engine):
    """Insert one row per owner table that exists at 0018 (asset comes with 0001)."""
    with engine.begin() as connection:
        snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "SELECT id, 100, :now FROM inventory_asset WHERE asset_key = 'default' "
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
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'nvd'")
        ).scalar_one()
        connection.execute(
            text(
                "INSERT INTO source_record (source_id, external_record_id, created_at) "
                "VALUES (:source, 'ext-backfill-1', :now)"
            ),
            {"source": source_id, "now": NOW},
        )
        return {"snapshot_id": snapshot_id, "vulnerability_id": vulnerability_id}


def _seed_assessment_with_receipt(engine, snapshot_id, vulnerability_id):
    """Insert one Assessment and a schema-valid receipt for it via plain SQL."""
    with engine.begin() as connection:
        assessment_id = connection.execute(
            text(
                "INSERT INTO assessment "
                "(vulnerability_id, inventory_snapshot_id, status, policy_version, "
                "engine_version, engine_build_ref, input_fingerprint, fingerprint_scheme, "
                "decision_trace, reason_code, summary, supersedes_assessment_id, evaluated_at) "
                "VALUES (:vulnerability, :snapshot, 'unknown', 'policy-v1', 'engine-v1', NULL, "
                ":fingerprint, 'sa-canonical-json-v1-sha256', '{}', 'insufficient_evidence', "
                "'Assessment requires review.', NULL, :now) RETURNING id"
            ),
            {
                "vulnerability": vulnerability_id,
                "snapshot": snapshot_id,
                "fingerprint": "a" * 64,
                "now": NOW,
            },
        ).scalar_one()
        receipt_id = connection.execute(
            text(
                "INSERT INTO assessment_state_receipt "
                "(assessment_id, vulnerability_id, inventory_snapshot_id, schema_version, "
                "semantics_digest, manifest_json, manifest_digest, created_at) "
                "VALUES (:assessment, :vulnerability, :snapshot, 'assessment-state-v1', "
                ":digest, '{}', :digest, :now) RETURNING id"
            ),
            {
                "assessment": assessment_id,
                "vulnerability": vulnerability_id,
                "snapshot": snapshot_id,
                "digest": "b" * 64,
                "now": NOW,
            },
        ).scalar_one()
    return assessment_id, receipt_id


def test_upgrade_creates_tables_and_full_trigger_set(tmp_path):
    database = tmp_path / "state-migration.sqlite3"
    _upgrade(database, PREVIOUS_REVISION)
    engine = _engine(database)
    _seed_owners(engine)
    engine.dispose()

    _upgrade(database)

    engine = _engine(database)
    try:
        inspector = inspect(engine)
        assert "assessment_state_version" in inspector.get_table_names()
        assert "assessment_state_receipt" in inspector.get_table_names()

        triggers = _trigger_names(engine)
        assert STATE_TRIGGER_NAMES <= triggers

        with engine.connect() as connection:
            version = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert version == NEW_REVISION
    finally:
        engine.dispose()


def test_upgrade_backfills_initial_versions_for_existing_owners(tmp_path):
    database = tmp_path / "state-backfill.sqlite3"
    _upgrade(database, PREVIOUS_REVISION)
    engine = _engine(database)
    seeded = _seed_owners(engine)
    engine.dispose()

    _upgrade(database)

    engine = _engine(database)
    try:
        with engine.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT owner_type, owner_id, version, updated_at "
                    "FROM assessment_state_version ORDER BY owner_type, owner_id"
                )
            ).all()
        versions = {(row[0], row[1]): row[2] for row in rows}
        assert versions[("inventory_asset", 1)] == 1
        assert versions[("inventory_snapshot", seeded["snapshot_id"])] == 1
        assert versions[("vulnerability", seeded["vulnerability_id"])] == 1
        assert versions[("source", 1)] == 1
        assert versions[("source_record", 1)] == 1
        for row in rows:
            assert len(row[3]) == 24
            assert row[3].endswith("Z")
    finally:
        engine.dispose()


def test_receipt_scope_trigger_rejects_mismatched_scope(tmp_path):
    database = tmp_path / "state-scope.sqlite3"
    _upgrade(database)
    engine = _engine(database)
    try:
        with engine.begin() as connection:
            snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 100, :now FROM inventory_asset WHERE asset_key = 'default' "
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
            assessment_id = connection.execute(
                text(
                    "INSERT INTO assessment "
                    "(vulnerability_id, inventory_snapshot_id, status, policy_version, "
                    "engine_version, engine_build_ref, input_fingerprint, fingerprint_scheme, "
                    "decision_trace, reason_code, summary, supersedes_assessment_id, evaluated_at) "
                    "VALUES (:vulnerability, :snapshot, 'unknown', 'policy-v1', 'engine-v1', NULL, "
                    ":fingerprint, 'sa-canonical-json-v1-sha256', '{}', 'insufficient_evidence', "
                    "'Assessment requires review.', NULL, :now) RETURNING id"
                ),
                {
                    "vulnerability": vulnerability_id,
                    "snapshot": snapshot_id,
                    "fingerprint": "a" * 64,
                    "now": NOW,
                },
            ).scalar_one()

            with pytest.raises(IntegrityError, match="scope does not match"):
                connection.execute(
                    text(
                        "INSERT INTO assessment_state_receipt "
                        "(assessment_id, vulnerability_id, inventory_snapshot_id, "
                        "schema_version, semantics_digest, manifest_json, manifest_digest, "
                        "created_at) "
                        "VALUES (:assessment, :vulnerability, :snapshot, "
                        "'assessment-state-v1', :digest, '{}', :digest, :now)"
                    ),
                    {
                        "assessment": assessment_id,
                        "vulnerability": other_vulnerability_id,
                        "snapshot": snapshot_id,
                        "digest": "b" * 64,
                        "now": NOW,
                    },
                )

            # The consistent scope inserts without error.
            connection.execute(
                text(
                    "INSERT INTO assessment_state_receipt "
                    "(assessment_id, vulnerability_id, inventory_snapshot_id, "
                    "schema_version, semantics_digest, manifest_json, manifest_digest, "
                    "created_at) "
                    "VALUES (:assessment, :vulnerability, :snapshot, "
                    "'assessment-state-v1', :digest, '{}', :digest, :now)"
                ),
                {
                    "assessment": assessment_id,
                    "vulnerability": vulnerability_id,
                    "snapshot": snapshot_id,
                    "digest": "b" * 64,
                    "now": NOW,
                },
            )
    finally:
        engine.dispose()


def test_receipt_rejects_invalid_digests_and_is_immutable(tmp_path):
    database = tmp_path / "state-receipt-guards.sqlite3"
    _upgrade(database)
    engine = _engine(database)
    try:
        with engine.begin() as connection:
            snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 100, :now FROM inventory_asset WHERE asset_key = 'default' "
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
            assessment_id = connection.execute(
                text(
                    "INSERT INTO assessment "
                    "(vulnerability_id, inventory_snapshot_id, status, policy_version, "
                    "engine_version, engine_build_ref, input_fingerprint, fingerprint_scheme, "
                    "decision_trace, reason_code, summary, supersedes_assessment_id, evaluated_at) "
                    "VALUES (:vulnerability, :snapshot, 'unknown', 'policy-v1', 'engine-v1', NULL, "
                    ":fingerprint, 'sa-canonical-json-v1-sha256', '{}', 'insufficient_evidence', "
                    "'Assessment requires review.', NULL, :now) RETURNING id"
                ),
                {
                    "vulnerability": vulnerability_id,
                    "snapshot": snapshot_id,
                    "fingerprint": "a" * 64,
                    "now": NOW,
                },
            ).scalar_one()

            with pytest.raises(IntegrityError):
                connection.execute(
                    text(
                        "INSERT INTO assessment_state_receipt "
                        "(assessment_id, vulnerability_id, inventory_snapshot_id, "
                        "schema_version, semantics_digest, manifest_json, manifest_digest, "
                        "created_at) "
                        "VALUES (:assessment, :vulnerability, :snapshot, "
                        "'assessment-state-v1', 'not-a-digest', '{}', :digest, :now)"
                    ),
                    {
                        "assessment": assessment_id,
                        "vulnerability": vulnerability_id,
                        "snapshot": snapshot_id,
                        "digest": "b" * 64,
                        "now": NOW,
                    },
                )

            receipt_id = connection.execute(
                text(
                    "INSERT INTO assessment_state_receipt "
                    "(assessment_id, vulnerability_id, inventory_snapshot_id, "
                    "schema_version, semantics_digest, manifest_json, manifest_digest, "
                    "created_at) "
                    "VALUES (:assessment, :vulnerability, :snapshot, "
                    "'assessment-state-v1', :digest, '{}', :digest, :now) RETURNING id"
                ),
                {
                    "assessment": assessment_id,
                    "vulnerability": vulnerability_id,
                    "snapshot": snapshot_id,
                    "digest": "b" * 64,
                    "now": NOW,
                },
            ).scalar_one()

        with engine.begin() as connection:
            with pytest.raises(IntegrityError, match="receipts are immutable"):
                connection.execute(
                    text(
                        "UPDATE assessment_state_receipt SET manifest_json = '{}' "
                        "WHERE id = :id"
                    ),
                    {"id": receipt_id},
                )
            with pytest.raises(IntegrityError, match="receipts are immutable"):
                connection.execute(
                    text("DELETE FROM assessment_state_receipt WHERE id = :id"),
                    {"id": receipt_id},
                )

        with engine.begin() as connection:
            with pytest.raises(IntegrityError):
                connection.execute(
                    text(
                        "INSERT INTO assessment_state_version "
                        "(owner_type, owner_id, version, updated_at) "
                        "VALUES ('unknown_owner', 1, 1, :now)"
                    ),
                    {"now": NOW},
                )
            with pytest.raises(IntegrityError):
                connection.execute(
                    text(
                        "INSERT INTO assessment_state_version "
                        "(owner_type, owner_id, version, updated_at) "
                        "VALUES ('vulnerability', 99, 0, :now)"
                    ),
                    {"now": NOW},
                )
    finally:
        engine.dispose()


def test_downgrade_refuses_while_receipts_exist(tmp_path):
    database = tmp_path / "state-downgrade-refusal.sqlite3"
    _upgrade(database)
    engine = _engine(database)
    seeded = _seed_owners(engine)
    _seed_assessment_with_receipt(
        engine, seeded["snapshot_id"], seeded["vulnerability_id"]
    )
    engine.dispose()

    with pytest.raises(RuntimeError, match="state receipts exist"):
        _downgrade(database)

    engine = _engine(database)
    try:
        with engine.connect() as connection:
            version = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert version == NEW_REVISION
    finally:
        engine.dispose()


def test_downgrade_without_receipts_drops_state_and_reupgrade_backfills(tmp_path):
    database = tmp_path / "state-downgrade-clean.sqlite3"
    _upgrade(database)
    engine = _engine(database)
    seeded = _seed_owners(engine)
    engine.dispose()

    _downgrade(database)

    engine = _engine(database)
    try:
        inspector = inspect(engine)
        assert "assessment_state_version" not in inspector.get_table_names()
        assert "assessment_state_receipt" not in inspector.get_table_names()
        triggers = _trigger_names(engine)
        assert not (STATE_TRIGGER_NAMES & triggers)
        with engine.connect() as connection:
            version = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert version == PREVIOUS_REVISION
    finally:
        engine.dispose()

    _upgrade(database)
    engine = _engine(database)
    try:
        with engine.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT owner_type, owner_id, version "
                    "FROM assessment_state_version "
                    "WHERE owner_type = 'vulnerability' AND owner_id = :id"
                ),
                {"id": seeded["vulnerability_id"]},
            ).all()
        assert rows == [("vulnerability", seeded["vulnerability_id"], 1)]
    finally:
        engine.dispose()