"""Assessment state receipts through the persistence service (migration 0019).

Covers receipt creation inside the caller-owned transaction, manifest scope
(every correlated source record and source, including unselected evidence),
determinism, validation against state changes, semantics identity, atomicity
and the one-to-one receipt/Assessment contract. Stage 1 changes no evaluation
behavior: every persist still writes the full Assessment.
"""

from datetime import datetime, timezone
from dataclasses import replace
from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, text

from security_agent.assessment.dto import (
    AffectedProductClaimInputDraft,
    AffectedProductExtractionInputDraft,
    AssessmentData,
    AssessmentDraft,
    AssessmentEvidenceDraft,
    InventoryComponentInputDraft,
    InventoryComponentSlotInputDraft,
    SourceRecordRevisionInputDraft,
    VulnerabilitySourceRecordInputDraft,
)
from security_agent.assessment.exceptions import (
    AssessmentIntegrityError,
)
from security_agent.assessment.hashing import ASSESSMENT_HASH_SCHEME
from security_agent.assessment.persistence import AssessmentPersistenceService
from security_agent.assessment.semantics_identity import get_semantics_identity
from security_agent.assessment.state_receipts import (
    REASON_SEMANTICS_IDENTITY_CHANGED,
    REASON_STATE_MANIFEST_CHANGED,
    AssessmentStateReceiptService,
)
from security_agent.db import create_sqlite_engine


ROOT = Path(__file__).parents[2]
NOW = "2026-01-02T03:04:05.123456Z"


def _upgrade(database_path):
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location", str(ROOT / "src" / "security_agent" / "migrations")
    )
    config.attributes["database_path"] = str(database_path.resolve())
    command.upgrade(config, "head")


def _seed(engine, *, second_correlation=True):
    with engine.begin() as connection:
        snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "SELECT id, 501, :now FROM inventory_asset WHERE asset_key = 'default' "
                "RETURNING id"
            ),
            {"now": NOW},
        ).scalar_one()
        component_id = connection.execute(
            text(
                "INSERT INTO inventory_component "
                "(snapshot_id, component_type, presence_state, package_name, package_id, "
                "package_version, installation_source, source_type, source_reference) "
                "VALUES (:snapshot, 'nginx', 'present', 'nginx', 'nginx', '1.2.3', "
                "'apt', 'manual_test', 'test://inventory') RETURNING id"
            ),
            {"snapshot": snapshot_id},
        ).scalar_one()
        connection.execute(
            text(
                "INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) "
                "VALUES (:id, :now)"
            ),
            {"id": snapshot_id, "now": NOW},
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
                "VALUES (:source, 'CVE-2026-50100', :now) RETURNING id"
            ),
            {"source": source_id, "now": NOW},
        ).scalar_one()
        revision_id = connection.execute(
            text(
                "INSERT INTO source_record_revision "
                "(source_record_id, source_run_id, source_id, revision_number, content_hash, "
                "hash_scheme, payload_json, source_published_at, source_updated_at, source_url, observed_at) "
                "VALUES (:record, :run, :source, 1, :hash, 'json-canonical-v1', :payload, "
                ":published, :updated, 'https://source.invalid/cve', :now) RETURNING id"
            ),
            {
                "record": source_record_id,
                "run": run_id,
                "source": source_id,
                "hash": "d" * 64,
                "payload": '{"id":1}',
                "published": NOW,
                "updated": NOW,
                "now": NOW,
            },
        ).scalar_one()
        identifier_id = connection.execute(
            text(
                "INSERT INTO vulnerability_identifier "
                "(vulnerability_id, namespace, value, created_at) "
                "VALUES (:vulnerability, 'cve', 'CVE-2026-50100', :now) RETURNING id"
            ),
            {"vulnerability": vulnerability_id, "now": NOW},
        ).scalar_one()
        correlation_id = connection.execute(
            text(
                "INSERT INTO vulnerability_source_record "
                "(vulnerability_id, source_record_id, source_record_revision_id, "
                "vulnerability_identifier_id, created_at) "
                "VALUES (:vulnerability, :record, :revision, :identifier, :now) RETURNING id"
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
                "(source_record_id, source_record_revision_id, extractor_code, extractor_version, "
                "status, claims_count, completed_at, created_at) "
                "VALUES (:record, :revision, 'nvd-cpe', '2', 'completed', 1, :completed, :now) "
                "RETURNING id"
            ),
            {
                "record": source_record_id,
                "revision": revision_id,
                "completed": NOW,
                "now": NOW,
            },
        ).scalar_one()
        claim_id = connection.execute(
            text(
                "INSERT INTO affected_product_claim "
                "(vulnerability_id, source_record_id, source_record_revision_id, extraction_id, "
                "vendor, product, vulnerable, cpe_2_3, ecosystem, package_identifier, version_scheme, "
                "version_expression, lower_version, lower_inclusive, upper_version, upper_inclusive, "
                "fixed_versions, parser_status, source_locator, configuration_context, created_at) "
                "VALUES (:vulnerability, :record, :revision, :extraction, 'vendor', 'product', 1, "
                "'cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*', NULL, NULL, 'cpe', NULL, NULL, NULL, "
                "NULL, NULL, '[]', 'parsed', '/configurations/0/nodes/0/cpeMatch/0', '{\"operator\":\"OR\"}', :now) "
                "RETURNING id"
            ),
            {
                "vulnerability": vulnerability_id,
                "record": source_record_id,
                "revision": revision_id,
                "extraction": extraction_id,
                "now": NOW,
            },
        ).scalar_one()

        second: dict[str, int] = {}
        if second_correlation:
            # A second correlated record whose extraction/claim are NOT part of
            # any draft: the receipt manifest must still cover it so that
            # unselected evidence invalidates the receipt.
            second_record_id = connection.execute(
                text(
                    "INSERT INTO source_record (source_id, external_record_id, created_at) "
                    "VALUES (:source, 'CVE-2026-50100-SECOND', :now) RETURNING id"
                ),
                {"source": source_id, "now": NOW},
            ).scalar_one()
            second_revision_id = connection.execute(
                text(
                    "INSERT INTO source_record_revision "
                    "(source_record_id, source_run_id, source_id, revision_number, content_hash, "
                    "hash_scheme, payload_json, observed_at) "
                    "VALUES (:record, :run, :source, 1, :hash, 'json-canonical-v1', :payload, :now) "
                    "RETURNING id"
                ),
                {
                    "record": second_record_id,
                    "run": run_id,
                    "source": source_id,
                    "hash": "e" * 64,
                    "payload": '{"id":2}',
                    "now": NOW,
                },
            ).scalar_one()
            second_identifier_id = connection.execute(
                text(
                    "INSERT INTO vulnerability_identifier "
                    "(vulnerability_id, namespace, value, created_at) "
                    "VALUES (:vulnerability, 'cve', 'CVE-2026-50100-SECOND', :now) "
                    "RETURNING id"
                ),
                {"vulnerability": vulnerability_id, "now": NOW},
            ).scalar_one()
            connection.execute(
                text(
                    "INSERT INTO vulnerability_source_record "
                    "(vulnerability_id, source_record_id, source_record_revision_id, "
                    "vulnerability_identifier_id, created_at) "
                    "VALUES (:vulnerability, :record, :revision, :identifier, :now)"
                ),
                {
                    "vulnerability": vulnerability_id,
                    "record": second_record_id,
                    "revision": second_revision_id,
                    "identifier": second_identifier_id,
                    "now": NOW,
                },
            )
            second_extraction_id = connection.execute(
                text(
                    "INSERT INTO affected_product_extraction "
                    "(source_record_id, source_record_revision_id, extractor_code, extractor_version, "
                    "status, claims_count, completed_at, created_at) "
                    "VALUES (:record, :revision, 'nvd-cpe', '2', 'completed', 1, :completed, :now) "
                    "RETURNING id"
                ),
                {
                    "record": second_record_id,
                    "revision": second_revision_id,
                    "completed": NOW,
                    "now": NOW,
                },
            ).scalar_one()
            connection.execute(
                text(
                    "INSERT INTO affected_product_claim "
                    "(vulnerability_id, source_record_id, source_record_revision_id, extraction_id, "
                    "vendor, product, vulnerable, cpe_2_3, ecosystem, package_identifier, version_scheme, "
                    "version_expression, lower_version, lower_inclusive, upper_version, upper_inclusive, "
                    "fixed_versions, parser_status, source_locator, configuration_context, created_at) "
                    "VALUES (:vulnerability, :record, :revision, :extraction, 'vendor', 'product', 1, "
                    "NULL, NULL, NULL, 'cpe', NULL, NULL, NULL, NULL, NULL, '[]', 'parsed', "
                    "'/configurations/0/nodes/1/cpeMatch/0', '{\"operator\":\"OR\"}', :now)"
                ),
                {
                    "vulnerability": vulnerability_id,
                    "record": second_record_id,
                    "revision": second_revision_id,
                    "extraction": second_extraction_id,
                    "now": NOW,
                },
            )
            second = {
                "second_record_id": second_record_id,
                "second_revision_id": second_revision_id,
                "second_source_id": source_id,
            }
    return {
        "snapshot_id": snapshot_id,
        "component_id": component_id,
        "vulnerability_id": vulnerability_id,
        "source_id": source_id,
        "run_id": run_id,
        "source_record_id": source_record_id,
        "revision_id": revision_id,
        "identifier_id": identifier_id,
        "correlation_id": correlation_id,
        "extraction_id": extraction_id,
        "claim_id": claim_id,
        **second,
    }


def _draft(data, *, supersedes=None):
    assessment = AssessmentData(
        vulnerability_id=data["vulnerability_id"],
        inventory_snapshot_id=data["snapshot_id"],
        status="unknown",
        policy_version="policy-v1",
        engine_version="engine-v1",
        engine_build_ref=None,
        decision_trace={"rules": [{"result": "unknown"}]},
        reason_code="insufficient_evidence",
        summary="Assessment requires review.",
        supersedes_assessment_id=supersedes,
        evaluated_at=datetime(2026, 2, 3, 4, 5, 6, 123456, tzinfo=timezone.utc),
    )
    inputs = (
        InventoryComponentInputDraft(
            "nginx", "Current sealed inventory component.", data["component_id"]
        ),
        InventoryComponentSlotInputDraft(
            "os-slot",
            "Operating system component is not present.",
            "operating_system",
            {"state": "absent"},
        ),
        SourceRecordRevisionInputDraft(
            "revision", "Correlated source revision.", data["revision_id"], data["correlation_id"]
        ),
        VulnerabilitySourceRecordInputDraft(
            "correlation", "Exact CVE correlation.", data["revision_id"], data["correlation_id"]
        ),
        AffectedProductExtractionInputDraft(
            "extraction",
            "Completed extractor result, including zero claims.",
            data["revision_id"],
            data["extraction_id"],
            data["correlation_id"],
        ),
        AffectedProductClaimInputDraft(
            "claim",
            "Affected-product evidence.",
            data["claim_id"],
            data["revision_id"],
            data["extraction_id"],
            data["correlation_id"],
        ),
    )
    evidence = (
        AssessmentEvidenceDraft(
            "nginx", "inventory_state", "insufficient", "The installed version needs review."
        ),
    )
    return AssessmentDraft(assessment, inputs, evidence)


def _connection(engine):
    connection = engine.connect()
    connection.exec_driver_sql("BEGIN IMMEDIATE")
    return connection


def _count(connection, table, **filters):
    clause = "SELECT COUNT(*) FROM {}".format(table)
    params = {}
    if filters:
        clause += " WHERE " + " AND ".join(
            "{} = :{}".format(column, column) for column in filters
        )
        params = dict(filters)
    return connection.execute(text(clause), params).scalar_one()


def _receipt_row(connection, receipt_id):
    return connection.execute(
        text("SELECT * FROM assessment_state_receipt WHERE id = :id"),
        {"id": receipt_id},
    ).mappings().one()


def _version(engine, owner_type, owner_id):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT version FROM assessment_state_version "
                "WHERE owner_type = :owner_type AND owner_id = :owner_id"
            ),
            {"owner_type": owner_type, "owner_id": owner_id},
        ).scalar_one_or_none()


def test_persist_creates_receipt_with_trustworthy_identity(tmp_path):
    database = tmp_path / "state-receipts-persist.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        connection = _connection(engine)
        try:
            result = AssessmentPersistenceService().persist(connection, _draft(data))
            receipt = _receipt_row(connection, result.state_receipt_id)
            assert receipt["assessment_id"] == result.assessment_id
            assert receipt["vulnerability_id"] == data["vulnerability_id"]
            assert receipt["inventory_snapshot_id"] == data["snapshot_id"]
            assert receipt["schema_version"] == "assessment-state-v1"
            assert receipt["semantics_digest"] == get_semantics_identity()
            assert len(receipt["manifest_digest"]) == 64
            assert len(receipt["created_at"]) == 27
            # One receipt per Assessment.
            assert (
                _count(connection, "assessment_state_receipt") == 1
            )
            assert (
                _count(
                    connection,
                    "assessment",
                    id=result.assessment_id,
                )
                == 1
            )
        finally:
            connection.rollback()
            connection.close()
    finally:
        engine.dispose()


def test_manifest_covers_every_correlated_record_source_and_asset(tmp_path):
    database = tmp_path / "state-receipts-manifest.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        service = AssessmentStateReceiptService()
        connection = _connection(engine)
        try:
            manifest = service.build_manifest(
                connection,
                vulnerability_id=data["vulnerability_id"],
                inventory_snapshot_id=data["snapshot_id"],
            )
        finally:
            connection.rollback()
            connection.close()

        owners = {(owner.owner_type, owner.owner_id) for owner in manifest.owners}
        assert ("vulnerability", data["vulnerability_id"]) in owners
        assert ("inventory_snapshot", data["snapshot_id"]) in owners
        assert ("inventory_asset", 1) in owners
        assert ("source_record", data["source_record_id"]) in owners
        # The second correlated record is not part of any draft input, but the
        # manifest must still cover it.
        assert ("source_record", data["second_record_id"]) in owners
        assert ("source", data["source_id"]) in owners
        # Every listed owner has a positive recorded version.
        assert all(owner.version >= 1 for owner in manifest.owners)
        # Owners are sorted deterministically by (owner_type, owner_id).
        keys = [(owner.owner_type, owner.owner_id) for owner in manifest.owners]
        assert keys == sorted(keys)
    finally:
        engine.dispose()


def test_manifest_is_deterministic(tmp_path):
    database = tmp_path / "state-receipts-determinism.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        service = AssessmentStateReceiptService()
        connection = _connection(engine)
        try:
            first = service.build_manifest(
                connection,
                vulnerability_id=data["vulnerability_id"],
                inventory_snapshot_id=data["snapshot_id"],
            )
            second = service.build_manifest(
                connection,
                vulnerability_id=data["vulnerability_id"],
                inventory_snapshot_id=data["snapshot_id"],
            )
        finally:
            connection.rollback()
            connection.close()
        assert first.canonical_json() == second.canonical_json()
        assert first.digest() == second.digest()

        from security_agent.assessment.hashing import CanonicalJSON

        assert first.digest() == CanonicalJSON.digest(first.canonical_payload())
    finally:
        engine.dispose()


def test_validation_is_valid_for_unchanged_state(tmp_path):
    database = tmp_path / "state-receipts-valid.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        service = AssessmentStateReceiptService()
        connection = _connection(engine)
        try:
            result = AssessmentPersistenceService().persist(connection, _draft(data))
            receipt = _receipt_row(connection, result.state_receipt_id)
            validation = service.validate_receipt(connection, receipt)
            assert validation.valid
            assert validation.reasons == ()
            assert validation.changed_owners == ()
        finally:
            connection.rollback()
            connection.close()
    finally:
        engine.dispose()


def test_new_identifier_invalidates_receipt(tmp_path):
    database = tmp_path / "state-receipts-identifier.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        service = AssessmentStateReceiptService()
        connection = _connection(engine)
        try:
            result = AssessmentPersistenceService().persist(connection, _draft(data))
            connection.commit()
        finally:
            connection.close()

        recorded_vulnerability_version = _version(
            engine, "vulnerability", data["vulnerability_id"]
        )

        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO vulnerability_identifier "
                    "(vulnerability_id, namespace, value, created_at) "
                    "VALUES (:vulnerability, 'cve', 'CVE-2026-50199', :now)"
                ),
                {"vulnerability": data["vulnerability_id"], "now": NOW},
            )

        connection = engine.connect()
        try:
            validation = service.validate_receipt(
                connection,
                _receipt_row(connection, result.state_receipt_id),
            )
            assert not validation.valid
            assert validation.reasons == (REASON_STATE_MANIFEST_CHANGED,)
            assert (
                data["vulnerability_id"],
                recorded_vulnerability_version,
                recorded_vulnerability_version + 1,
            ) in [
                (
                    change.owner_id,
                    change.recorded_version,
                    change.current_version,
                )
                for change in validation.changed_owners
                if change.owner_type == "vulnerability"
            ]
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_new_revision_on_correlated_record_invalidates_receipt(tmp_path):
    database = tmp_path / "state-receipts-revision.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        service = AssessmentStateReceiptService()
        connection = _connection(engine)
        try:
            result = AssessmentPersistenceService().persist(connection, _draft(data))
            connection.commit()
        finally:
            connection.close()

        recorded_record_version = _version(
            engine, "source_record", data["source_record_id"]
        )

        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO source_record_revision "
                    "(source_record_id, source_run_id, source_id, revision_number, "
                    "content_hash, hash_scheme, payload_json, observed_at) "
                    "VALUES (:record, :run, :source, 2, :hash, 'json-canonical-v1', "
                    ":payload, :now)"
                ),
                {
                    "record": data["source_record_id"],
                    "run": data["run_id"],
                    "source": data["source_id"],
                    "hash": "f" * 64,
                    "payload": '{"id":1,"revision":2}',
                    "now": NOW,
                },
            )

        connection = engine.connect()
        try:
            validation = service.validate_receipt(
                connection,
                _receipt_row(connection, result.state_receipt_id),
            )
            assert not validation.valid
            assert REASON_STATE_MANIFEST_CHANGED in validation.reasons
            assert any(
                change.owner_type == "source_record"
                and change.owner_id == data["source_record_id"]
                and change.recorded_version == recorded_record_version
                and change.current_version == recorded_record_version + 1
                for change in validation.changed_owners
            )
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_new_snapshot_invalidates_via_inventory_asset(tmp_path):
    database = tmp_path / "state-receipts-snapshot.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        service = AssessmentStateReceiptService()
        connection = _connection(engine)
        try:
            result = AssessmentPersistenceService().persist(connection, _draft(data))
            connection.commit()
        finally:
            connection.close()

        recorded_asset_version = _version(engine, "inventory_asset", 1)

        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 502, :now FROM inventory_asset WHERE asset_key = 'default'"
                ),
                {"now": NOW},
            )

        connection = engine.connect()
        try:
            validation = service.validate_receipt(
                connection,
                _receipt_row(connection, result.state_receipt_id),
            )
            assert not validation.valid
            assert any(
                change.owner_type == "inventory_asset"
                and change.recorded_version == recorded_asset_version
                and change.current_version == recorded_asset_version + 1
                for change in validation.changed_owners
            )
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_changed_semantics_digest_is_detected(tmp_path):
    database = tmp_path / "state-receipts-semantics.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        # Receipts are immutable, so simulate an older build by inserting the
        # receipt directly with a different semantics digest.
        with engine.begin() as connection:
            assessment_id = connection.execute(
                text(
                    "INSERT INTO assessment "
                    "(vulnerability_id, inventory_snapshot_id, status, policy_version, "
                    "engine_version, engine_build_ref, input_fingerprint, fingerprint_scheme, "
                    "decision_trace, reason_code, summary, supersedes_assessment_id, evaluated_at) "
                    "VALUES (:vulnerability, :snapshot, 'unknown', 'policy-v1', 'engine-v1', NULL, "
                    ":fingerprint, :scheme, '{}', 'insufficient_evidence', "
                    "'Assessment requires review.', NULL, :now) RETURNING id"
                ),
                {
                    "vulnerability": data["vulnerability_id"],
                    "snapshot": data["snapshot_id"],
                    "fingerprint": "a" * 64,
                    "scheme": ASSESSMENT_HASH_SCHEME,
                    "now": NOW,
                },
            ).scalar_one()
            receipt_id = connection.execute(
                text(
                    "INSERT INTO assessment_state_receipt "
                    "(assessment_id, vulnerability_id, inventory_snapshot_id, "
                    "schema_version, semantics_digest, manifest_json, manifest_digest, created_at) "
                    "VALUES (:assessment, :vulnerability, :snapshot, 'assessment-state-v1', "
                    ":digest, '{}', :digest, :now) RETURNING id"
                ),
                {
                    "assessment": assessment_id,
                    "vulnerability": data["vulnerability_id"],
                    "snapshot": data["snapshot_id"],
                    "digest": "c" * 64,
                    "now": NOW,
                },
            ).scalar_one()

        connection = engine.connect()
        try:
            validation = AssessmentStateReceiptService().validate_receipt(
                connection, _receipt_row(connection, receipt_id)
            )
            assert not validation.valid
            assert REASON_SEMANTICS_IDENTITY_CHANGED in validation.reasons
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_missing_version_row_rolls_back_the_whole_persistence(tmp_path):
    database = tmp_path / "state-receipts-atomicity.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)

        with engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM assessment_state_version "
                    "WHERE owner_type = 'vulnerability' AND owner_id = :id"
                ),
                {"id": data["vulnerability_id"]},
            )

        connection = _connection(engine)
        try:
            with pytest.raises(AssessmentIntegrityError, match="Missing assessment state version"):
                AssessmentPersistenceService().persist(connection, _draft(data))
            # The nested transaction rolled back: no Assessment, inputs,
            # evidence or receipt row survived.
            assert _count(connection, "assessment") == 0
            assert _count(connection, "assessment_input") == 0
            assert _count(connection, "assessment_evidence") == 0
            assert _count(connection, "assessment_state_receipt") == 0
        finally:
            connection.rollback()
            connection.close()
    finally:
        engine.dispose()


def test_supersede_chain_produces_one_receipt_per_assessment(tmp_path):
    database = tmp_path / "state-receipts-chain.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        connection = _connection(engine)
        try:
            first = AssessmentPersistenceService().persist(connection, _draft(data))
            successor = _draft(data, supersedes=first.assessment_id)
            second = AssessmentPersistenceService().persist(connection, successor)
            assert second.state_receipt_id != first.state_receipt_id
            assert (
                _count(connection, "assessment_state_receipt") == 2
            )
            assert (
                _count(connection, "assessment") == 2
            )
            receipt = _receipt_row(connection, second.state_receipt_id)
            assert receipt["assessment_id"] == second.assessment_id
        finally:
            connection.rollback()
            connection.close()
    finally:
        engine.dispose()