from datetime import datetime, timezone
from dataclasses import replace
from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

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
    AssessmentInputValidationError,
    AssessmentPersistenceError,
    AssessmentTransactionError,
)
from security_agent.assessment.fingerprint import (
    AssessmentFingerprintService,
    HashedInput,
)
from security_agent.assessment.hashing import ASSESSMENT_HASH_SCHEME, InputContentHasher
from security_agent.assessment.persistence import AssessmentPersistenceService
from security_agent.db import create_sqlite_engine


ROOT = Path(__file__).parents[2]
NOW = "2026-01-02T03:04:05.123456Z"


def _upgrade(database_path, revision="head"):
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "src" / "security_agent" / "migrations"))
    config.attributes["database_path"] = str(database_path.resolve())
    command.upgrade(config, revision)


def _seed(engine, *, include_claim=True, claims_count_override=None):
    with engine.begin() as connection:
        snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "SELECT id, 501, :now FROM inventory_asset WHERE asset_key = 'default' RETURNING id"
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
            text("INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) VALUES (:id, :now)"),
            {"id": snapshot_id, "now": NOW},
        )
        vulnerability_id = connection.execute(
            text("INSERT INTO vulnerability (created_at, updated_at) VALUES (:now, :now) RETURNING id"),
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
                "INSERT INTO vulnerability_identifier (vulnerability_id, namespace, value, created_at) "
                "VALUES (:vulnerability, 'cve', 'CVE-2026-50100', :now) RETURNING id"
            ),
            {"vulnerability": vulnerability_id, "now": NOW},
        ).scalar_one()
        correlation_id = connection.execute(
            text(
                "INSERT INTO vulnerability_source_record "
                "(vulnerability_id, source_record_id, source_record_revision_id, vulnerability_identifier_id, created_at) "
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
        actual_claims_count = 1 if include_claim else 0
        recorded_claims_count = (
            actual_claims_count if claims_count_override is None else claims_count_override
        )
        extraction_id = connection.execute(
            text(
                "INSERT INTO affected_product_extraction "
                "(source_record_id, source_record_revision_id, extractor_code, extractor_version, "
                "status, claims_count, completed_at, created_at) "
                "VALUES (:record, :revision, 'nvd-cpe', '2', 'completed', :claims_count, :completed, :now) RETURNING id"
            ),
            {
                "record": source_record_id,
                "revision": revision_id,
                "claims_count": recorded_claims_count,
                "completed": NOW,
                "now": NOW,
            },
        ).scalar_one()
        claim_id = None
        if include_claim:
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
    return {
        "snapshot_id": snapshot_id,
        "component_id": component_id,
        "vulnerability_id": vulnerability_id,
        "revision_id": revision_id,
        "correlation_id": correlation_id,
        "extraction_id": extraction_id,
        "claim_id": claim_id,
    }


def _draft(data, *, supersedes=None, status="unknown", overrides=None, assessment_overrides=None):
    assessment = AssessmentData(
        vulnerability_id=data["vulnerability_id"],
        inventory_snapshot_id=data["snapshot_id"],
        status=status,
        policy_version="policy-v1",
        engine_version="engine-v1",
        engine_build_ref=None,
        decision_trace={"rules": [{"result": "unknown"}]},
        reason_code="insufficient_evidence",
        summary="Assessment requires review.",
        supersedes_assessment_id=supersedes,
        evaluated_at=datetime(2026, 2, 3, 4, 5, 6, 123456, tzinfo=timezone.utc),
    )
    assessment = replace(assessment, **(assessment_overrides or {}))
    inputs = (
        InventoryComponentInputDraft("nginx", "Current sealed inventory component.", data["component_id"]),
        InventoryComponentSlotInputDraft(
            "os-slot", "Operating system component is not present.", "operating_system", {"state": "absent"}
        ),
        SourceRecordRevisionInputDraft("revision", "Correlated source revision.", data["revision_id"], data["correlation_id"]),
        VulnerabilitySourceRecordInputDraft("correlation", "Exact CVE correlation.", data["revision_id"], data["correlation_id"]),
        AffectedProductExtractionInputDraft(
            "extraction", "Completed extractor result, including zero claims.", data["revision_id"], data["extraction_id"], data["correlation_id"]
        ),
    )
    if data["claim_id"] is not None:
        inputs += (
            AffectedProductClaimInputDraft(
                "claim", "Affected-product evidence.", data["claim_id"], data["revision_id"], data["extraction_id"], data["correlation_id"]
            ),
        )
    if overrides:
        inputs = tuple(replace(item, **overrides[item.input_key]) if item.input_key in overrides else item for item in inputs)
    evidence = (
        AssessmentEvidenceDraft("nginx", "inventory_state", "insufficient", "The installed version needs review."),
    )
    if data["claim_id"] is not None:
        evidence += (
            AssessmentEvidenceDraft("claim", "affected_product_claim", "supports_affected", "The source claim identifies this product."),
        )
    return AssessmentDraft(assessment, inputs, evidence)


def _connection_with_physical_transaction(engine):
    connection = engine.connect()
    connection.exec_driver_sql("BEGIN IMMEDIATE")
    return connection


def _count(connection, table):
    return connection.execute(text("SELECT COUNT(*) FROM {}".format(table))).scalar_one()


def test_assessment_persistence_saves_all_rows_and_leaves_outer_transaction_open(tmp_path):
    database = tmp_path / "assessment-persist.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        draft = _draft(data)
        connection = _connection_with_physical_transaction(engine)
        try:
            result = AssessmentPersistenceService().persist(connection, draft)
            assert result.input_count == 6
            assert result.evidence_count == 2
            assert len(result.input_fingerprint) == 64
            assert result.fingerprint_scheme == ASSESSMENT_HASH_SCHEME
            assert connection.in_transaction()
            assert connection.connection.driver_connection.in_transaction
            assert _count(connection, "assessment") == 1
            assert _count(connection, "assessment_input") == 6
            assert _count(connection, "assessment_evidence") == 2
            stored = connection.execute(
                text(
                    "SELECT input_fingerprint, fingerprint_scheme FROM assessment WHERE id = :id"
                ),
                {"id": result.assessment_id},
            ).one()
            assert stored == (result.input_fingerprint, ASSESSMENT_HASH_SCHEME)
            rows = connection.execute(
                text(
                    "SELECT input_type, content_hash, hash_scheme FROM assessment_input "
                    "WHERE assessment_id = :id ORDER BY id"
                ),
                {"id": result.assessment_id},
            ).all()
            assert len(rows) == 6
            assert all(len(row.content_hash) == 64 for row in rows)
            assert {row.hash_scheme for row in rows} == {ASSESSMENT_HASH_SCHEME}
            assert {row.input_type for row in rows} == {
                "inventory_component",
                "inventory_component_slot",
                "source_record_revision",
                "vulnerability_source_record",
                "affected_product_extraction",
                "affected_product_claim",
            }
            connection.rollback()
        finally:
            connection.close()
        with engine.connect() as connection:
            assert _count(connection, "assessment") == 0
            assert _count(connection, "assessment_input") == 0
            assert _count(connection, "assessment_evidence") == 0
    finally:
        engine.dispose()


def test_persistence_rejects_logical_but_not_physical_transaction(tmp_path):
    database = tmp_path / "assessment-transaction.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        draft = _draft(data)
        connection = engine.connect()
        try:
            with connection.begin():
                assert connection.in_transaction()
                assert not connection.connection.driver_connection.in_transaction
                with pytest.raises(AssessmentTransactionError):
                    AssessmentPersistenceService().persist(connection, draft)
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_no_evidence_is_rejected_before_database_writes(tmp_path):
    database = tmp_path / "assessment-no-evidence.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        with pytest.raises(AssessmentInputValidationError):
            AssessmentDraft(_draft(data).assessment, _draft(data).inputs, ())
        connection = _connection_with_physical_transaction(engine)
        try:
            assert _count(connection, "assessment") == 0
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_revision_input_is_valid_without_completed_extraction(tmp_path):
    database = tmp_path / "assessment-revision-without-extraction.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        complete = _draft(data)
        revision_input = complete.inputs[2]
        draft = AssessmentDraft(
            complete.assessment,
            (revision_input,),
            (AssessmentEvidenceDraft(
                "revision", "source_revision", "insufficient", "No completed extraction exists for this revision."
            ),),
        )
        connection = _connection_with_physical_transaction(engine)
        try:
            result = AssessmentPersistenceService().persist(connection, draft)
            assert result.input_count == 1
            assert result.evidence_count == 1
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_zero_claim_completed_extraction_is_valid_assessment_input(tmp_path):
    database = tmp_path / "assessment-zero-claims.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine, include_claim=False)
        draft = _draft(data)
        assert len(draft.inputs) == 5
        connection = _connection_with_physical_transaction(engine)
        try:
            result = AssessmentPersistenceService().persist(connection, draft)
            assert result.input_count == 5
            assert _count(connection, "affected_product_claim") == 0
            assert _count(connection, "assessment") == 1
            assert _count(connection, "assessment_input") == 5
            extraction = connection.execute(
                text(
                    "SELECT claims_count FROM affected_product_extraction WHERE id = :id"
                ),
                {"id": data["extraction_id"]},
            ).scalar_one()
            assert extraction == 0
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("input_index", "input_key", "evidence_type"),
    (
        (4, "extraction", "source_revision"),
        (5, "claim", "affected_product_claim"),
    ),
)
def test_claim_count_mismatch_is_rejected_before_assessment_insert(
    tmp_path, input_index, input_key, evidence_type
):
    database = tmp_path / f"assessment-claims-count-{input_key}.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine, claims_count_override=0)
        full_draft = _draft(data)
        draft = AssessmentDraft(
            full_draft.assessment,
            (full_draft.inputs[input_index],),
            (
                AssessmentEvidenceDraft(
                    input_key,
                    evidence_type,
                    "insufficient",
                    "The extraction data requires integrity validation.",
                ),
            ),
        )
        connection = _connection_with_physical_transaction(engine)
        try:
            with pytest.raises(AssessmentIntegrityError, match="claims_count"):
                AssessmentPersistenceService().persist(connection, draft)
            assert connection.in_transaction()
            assert connection.connection.driver_connection.in_transaction
            assert _count(connection, "assessment") == 0
            assert _count(connection, "assessment_input") == 0
            assert _count(connection, "assessment_evidence") == 0
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_evidence_failure_rolls_back_savepoint_but_not_outer_transaction(tmp_path):
    database = tmp_path / "assessment-savepoint-rollback.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE TRIGGER test_reject_assessment_evidence BEFORE INSERT "
                "ON assessment_evidence BEGIN SELECT RAISE(ABORT, 'injected evidence failure'); END"
            )
        connection = _connection_with_physical_transaction(engine)
        try:
            with pytest.raises(AssessmentIntegrityError) as exc_info:
                AssessmentPersistenceService().persist(connection, _draft(data))
            assert isinstance(exc_info.value.__cause__, IntegrityError)
            assert connection.in_transaction()
            assert connection.connection.driver_connection.in_transaction
            assert _count(connection, "assessment") == 0
            assert _count(connection, "assessment_input") == 0
            assert _count(connection, "assessment_evidence") == 0
            connection.rollback()
        finally:
            connection.close()
        with engine.begin() as connection:
            connection.exec_driver_sql("DROP TRIGGER test_reject_assessment_evidence")
    finally:
        engine.dispose()


def test_persistence_rejects_duplicate_roots_and_used_predecessors_but_allows_same_fingerprint(tmp_path):
    database = tmp_path / "assessment-history.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        first_connection = _connection_with_physical_transaction(engine)
        try:
            first = AssessmentPersistenceService().persist(first_connection, _draft(data))
            first_connection.commit()
        finally:
            first_connection.close()

        duplicate_connection = _connection_with_physical_transaction(engine)
        try:
            with pytest.raises(AssessmentIntegrityError):
                AssessmentPersistenceService().persist(duplicate_connection, _draft(data))
            duplicate_connection.rollback()
        finally:
            duplicate_connection.close()

        second_connection = _connection_with_physical_transaction(engine)
        try:
            second = AssessmentPersistenceService().persist(
                second_connection,
                _draft(
                    data,
                    supersedes=first.assessment_id,
                    status="affected",
                    assessment_overrides={
                        "policy_version": "policy-v2",
                        "engine_version": "engine-v2",
                        "engine_build_ref": "build-v2",
                    },
                ),
            )
            assert second.input_fingerprint != first.input_fingerprint
            second_connection.commit()
        finally:
            second_connection.close()

        third_connection = _connection_with_physical_transaction(engine)
        try:
            with pytest.raises(AssessmentIntegrityError, match="successor"):
                AssessmentPersistenceService().persist(
                    third_connection,
                    _draft(data, supersedes=first.assessment_id),
                )
            third_connection.rollback()
        finally:
            third_connection.close()
    finally:
        engine.dispose()


def test_invalid_database_references_and_source_links_are_rejected(tmp_path):
    database = tmp_path / "assessment-invalid-links.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        for bad in (
            _draft(data, overrides={"nginx": {"inventory_component_id": 999999}}),
            _draft(data, overrides={"revision": {"vulnerability_source_record_id": 999999}}),
            _draft(data, overrides={"correlation": {"source_record_revision_id": 999999}}),
            _draft(data, overrides={"extraction": {"affected_product_extraction_id": 999999}}),
            _draft(data, overrides={"claim": {"affected_product_claim_id": 999999}}),
        ):
            connection = _connection_with_physical_transaction(engine)
            try:
                with pytest.raises(AssessmentIntegrityError):
                    AssessmentPersistenceService().persist(connection, bad)
                assert _count(connection, "assessment") == 0
                connection.rollback()
            finally:
                connection.close()

        invalid_vulnerability = _draft(
            data, assessment_overrides={"vulnerability_id": 999999}
        )
        connection = _connection_with_physical_transaction(engine)
        try:
            with pytest.raises(AssessmentIntegrityError, match="Vulnerability"):
                AssessmentPersistenceService().persist(connection, invalid_vulnerability)
            assert _count(connection, "assessment") == 0
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_persistence_rejects_unsealed_snapshot_foreign_component_and_present_slot(tmp_path):
    database = tmp_path / "assessment-snapshot-links.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        with engine.begin() as connection:
            unsealed_snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 502, :now FROM inventory_asset WHERE asset_key='default' RETURNING id"
                ),
                {"now": NOW},
            ).scalar_one()
            foreign_snapshot_id = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 503, :now FROM inventory_asset WHERE asset_key='default' RETURNING id"
                ),
                {"now": NOW},
            ).scalar_one()
            foreign_component_id = connection.execute(
                text(
                    "INSERT INTO inventory_component "
                    "(snapshot_id, component_type, presence_state, package_name, package_id, "
                    "package_version, installation_source, source_type) "
                    "VALUES (:snapshot, 'nginx', 'absent', NULL, NULL, NULL, NULL, 'test') RETURNING id"
                ),
                {"snapshot": foreign_snapshot_id},
            ).scalar_one()
            connection.execute(
                text("INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) VALUES (:id, :now)"),
                {"id": foreign_snapshot_id, "now": NOW},
            )

        invalid_drafts = (
            _draft(data, assessment_overrides={"inventory_snapshot_id": unsealed_snapshot_id}),
            _draft(data, overrides={"nginx": {"inventory_component_id": foreign_component_id}}),
            _draft(data, overrides={"os-slot": {"component_type": "nginx"}}),
        )
        for invalid in invalid_drafts:
            connection = _connection_with_physical_transaction(engine)
            try:
                with pytest.raises(AssessmentIntegrityError):
                    AssessmentPersistenceService().persist(connection, invalid)
                assert _count(connection, "assessment") == 0
                connection.rollback()
            finally:
                connection.close()
    finally:
        engine.dispose()


def test_input_hasher_uses_persisted_projections_for_all_six_types(tmp_path):
    database = tmp_path / "assessment-hasher.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        draft = _draft(data)
        hasher = InputContentHasher()
        connection = _connection_with_physical_transaction(engine)
        try:
            hashes = [hasher.hash_input(connection, item, draft.assessment) for item in draft.inputs]
            assert len(hashes) == 6
            assert hashes[1] != hashes[4]
            assert all(hash_value == hasher.hash_input(connection, item, draft.assessment)
                       for item, hash_value in zip(draft.inputs, hashes, strict=True))
            extraction_projection = hasher.project(connection, draft.inputs[4], draft.assessment)
            assert extraction_projection["claims_count"] == 1
            assert extraction_projection["completed_at"] == NOW
            claim_projection = hasher.project(connection, draft.inputs[5], draft.assessment)
            assert "created_at" not in claim_projection
            assert claim_projection["vendor"] == "vendor"
            assert claim_projection["version_expression"] is None
            assert claim_projection["upper_version"] is None

            second_extraction_id = connection.execute(
                text(
                    "INSERT INTO affected_product_extraction "
                    "(source_record_id, source_record_revision_id, extractor_code, extractor_version, "
                    "status, claims_count, completed_at, created_at) "
                    "SELECT source_record_id, source_record_revision_id, extractor_code, '3', "
                    "status, 0, '2026-01-02T03:04:05.123457Z', created_at "
                    "FROM affected_product_extraction WHERE id = :id RETURNING id"
                ),
                {"id": data["extraction_id"]},
            ).scalar_one()
            second_extraction_draft = AffectedProductExtractionInputDraft(
                "new-extraction",
                "New extractor version completed with no claims.",
                data["revision_id"],
                second_extraction_id,
                data["correlation_id"],
            )
            assert hasher.hash_input(
                connection, second_extraction_draft, draft.assessment
            ) != hashes[4]
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_batched_input_hashing_matches_sequential_hashing(tmp_path):
    database = tmp_path / "assessment-batched-hasher.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        draft = _draft(data)
        hasher = InputContentHasher()
        service = AssessmentFingerprintService()
        connection = _connection_with_physical_transaction(engine)
        try:
            sequential_hashes = tuple(
                hasher.hash_input(connection, item, draft.assessment)
                for item in draft.inputs
            )
            batched_hashes = hasher.hash_inputs(
                connection, draft.inputs, draft.assessment
            )
            assert batched_hashes == sequential_hashes
            assert hasher.hash_inputs(connection, (), draft.assessment) == ()

            reordered = tuple(reversed(draft.inputs))
            reordered_batch = hasher.hash_inputs(
                connection, reordered, draft.assessment
            )
            reordered_sequential = tuple(
                hasher.hash_input(connection, item, draft.assessment)
                for item in reordered
            )
            assert reordered_batch == reordered_sequential

            fingerprint, hashed_inputs = service.compute_for_draft(
                connection, draft, hasher
            )
            expected = service.compute(
                draft.assessment,
                tuple(
                    HashedInput(item, hash_value)
                    for item, hash_value in zip(
                        draft.inputs, sequential_hashes, strict=True
                    )
                ),
            )
            assert fingerprint == expected
            assert tuple(item.content_hash for item in hashed_inputs) == sequential_hashes
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_batched_input_hashing_preserves_single_input_errors_and_order(tmp_path):
    database = tmp_path / "assessment-batched-hasher-errors.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        draft = _draft(data)
        assessment = draft.assessment
        hasher = InputContentHasher()
        invalid_inputs = (
            InventoryComponentInputDraft("missing-component", "missing", 999999),
            InventoryComponentSlotInputDraft(
                "present-slot", "present", "nginx", {"absent": True}
            ),
            SourceRecordRevisionInputDraft(
                "missing-revision", "missing", 999999, data["correlation_id"]
            ),
            VulnerabilitySourceRecordInputDraft(
                "wrong-correlation-revision",
                "mismatch",
                data["revision_id"] + 1000,
                data["correlation_id"],
            ),
            AffectedProductExtractionInputDraft(
                "wrong-extraction",
                "mismatch",
                data["revision_id"],
                data["extraction_id"] + 1000,
                data["correlation_id"],
            ),
            AffectedProductClaimInputDraft(
                "wrong-claim",
                "mismatch",
                data["claim_id"] + 1000,
                data["revision_id"],
                data["extraction_id"],
                data["correlation_id"],
            ),
        )
        connection = _connection_with_physical_transaction(engine)
        try:
            for invalid_input in invalid_inputs:
                with pytest.raises(AssessmentIntegrityError) as single_error:
                    hasher.hash_input(connection, invalid_input, assessment)
                with pytest.raises(AssessmentIntegrityError) as batch_error:
                    hasher.hash_inputs(connection, (invalid_input,), assessment)
                assert str(batch_error.value) == str(single_error.value)

            first_invalid = invalid_inputs[2]
            second_invalid = invalid_inputs[0]
            with pytest.raises(AssessmentIntegrityError) as first_error:
                hasher.hash_inputs(
                    connection, (first_invalid, second_invalid), assessment
                )
            assert str(first_error.value) == "SourceRecordRevision does not exist."
            with pytest.raises(AssessmentIntegrityError) as reversed_error:
                hasher.hash_inputs(
                    connection, (second_invalid, first_invalid), assessment
                )
            assert str(reversed_error.value) == (
                "Inventory component does not belong to the assessed Snapshot."
            )
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_batched_input_hashing_preserves_claim_count_errors(tmp_path):
    database = tmp_path / "assessment-batched-hasher-claims.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine, claims_count_override=0)
        draft = _draft(data)
        hasher = InputContentHasher()
        extraction_input = draft.inputs[4]
        claim_input = draft.inputs[5]
        connection = _connection_with_physical_transaction(engine)
        try:
            for invalid_input in (extraction_input, claim_input):
                with pytest.raises(AssessmentIntegrityError) as single_error:
                    hasher.hash_input(connection, invalid_input, draft.assessment)
                with pytest.raises(AssessmentIntegrityError) as batch_error:
                    hasher.hash_inputs(
                        connection, (invalid_input,), draft.assessment
                    )
                assert str(single_error.value) == (
                    "AffectedProductExtraction claims_count does not match "
                    "stored Claims."
                )
                assert str(batch_error.value) == str(single_error.value)
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def _assert_no_assessment_writes(connection):
    for table in (
        "assessment",
        "assessment_input",
        "assessment_evidence",
        "assessment_state_receipt",
        "outbox_message",
    ):
        assert _count(connection, table) == 0


def test_prepared_fingerprint_reuses_hashes_without_recomputing(tmp_path, monkeypatch):
    database = tmp_path / "assessment-prepared-fingerprint.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        draft = _draft(data)
        hasher = InputContentHasher()
        fingerprint_service = AssessmentFingerprintService()
        connection = _connection_with_physical_transaction(engine)
        try:
            expected_fingerprint, expected_hashed_inputs = (
                fingerprint_service.compute_for_draft(connection, draft, hasher)
            )
            prepared = fingerprint_service.prepare_for_draft(
                connection, draft, hasher
            )
            assert prepared.fingerprint == expected_fingerprint
            assert prepared.hashed_inputs == expected_hashed_inputs
            root_transaction = connection.get_transaction()

            def _explode(*args, **kwargs):
                raise AssertionError(
                    "persist must reuse the validated prepared fingerprint"
                )

            monkeypatch.setattr(
                AssessmentFingerprintService, "compute_for_draft", _explode
            )
            result = AssessmentPersistenceService().persist(
                connection, draft, prepared_fingerprint=prepared
            )

            assert result.input_fingerprint == expected_fingerprint
            assert result.fingerprint_scheme == ASSESSMENT_HASH_SCHEME
            assert connection.in_transaction()
            assert connection.connection.driver_connection.in_transaction
            assert connection.get_transaction() is root_transaction
            stored = connection.execute(
                text(
                    "SELECT content_hash FROM assessment_input "
                    "WHERE assessment_id = :id ORDER BY id"
                ),
                {"id": result.assessment_id},
            ).scalars().all()
            assert tuple(stored) == tuple(
                item.content_hash for item in expected_hashed_inputs
            )
            stored_fingerprint = connection.execute(
                text(
                    "SELECT input_fingerprint FROM assessment WHERE id = :id"
                ),
                {"id": result.assessment_id},
            ).scalar_one()
            assert stored_fingerprint == expected_fingerprint
            connection.rollback()
            assert _count(connection, "assessment") == 0
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_prepared_fingerprint_requires_active_physical_transaction(tmp_path):
    database = tmp_path / "assessment-prepare-transaction.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        draft = _draft(data)
        service = AssessmentFingerprintService()
        with engine.connect() as connection:
            with pytest.raises(AssessmentTransactionError):
                service.prepare_for_draft(
                    connection, draft, InputContentHasher()
                )
            with connection.begin():
                assert not connection.connection.driver_connection.in_transaction
                with pytest.raises(AssessmentTransactionError):
                    service.prepare_for_draft(
                        connection, draft, InputContentHasher()
                    )
    finally:
        engine.dispose()


def test_prepared_fingerprint_contract_failures_are_rejected_before_writes(
    tmp_path, monkeypatch
):
    database = tmp_path / "assessment-prepared-contract.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        draft = _draft(data)

        def _mutate(connection, draft, prepared):
            changed_input = replace(
                draft.inputs[0], selection_reason="Changed input binding."
            )
            changed_draft = AssessmentDraft(
                draft.assessment, (changed_input,) + draft.inputs[1:], draft.evidence
            )
            changed_assessment = replace(
                draft.assessment, policy_version="policy-v2"
            )
            policy_draft = AssessmentDraft(
                changed_assessment, draft.inputs, draft.evidence
            )
            first_hashed = prepared.hashed_inputs[0]
            return {
                "wrong_type_string": (
                    draft,
                    "0" * 64,
                    AssessmentInputValidationError,
                ),
                "wrong_type_object": (
                    draft,
                    object(),
                    AssessmentInputValidationError,
                ),
                "scheme_mismatch": (
                    draft,
                    replace(prepared, fingerprint_scheme="legacy"),
                    AssessmentIntegrityError,
                ),
                "fingerprint_tampered": (
                    draft,
                    replace(prepared, fingerprint="0" * 64),
                    AssessmentIntegrityError,
                ),
                "hash_tampered": (
                    draft,
                    replace(
                        prepared,
                        hashed_inputs=(
                            HashedInput(first_hashed.draft, "0" * 64),
                        )
                        + prepared.hashed_inputs[1:],
                    ),
                    AssessmentIntegrityError,
                ),
                "hash_malformed": (
                    draft,
                    replace(
                        prepared,
                        hashed_inputs=(
                            HashedInput(first_hashed.draft, "not-sha256"),
                        )
                        + prepared.hashed_inputs[1:],
                    ),
                    AssessmentIntegrityError,
                ),
                "hash_not_tuple": (
                    draft,
                    replace(prepared, hashed_inputs=list(prepared.hashed_inputs)),
                    AssessmentIntegrityError,
                ),
                "hash_length_mismatch": (
                    draft,
                    replace(prepared, hashed_inputs=prepared.hashed_inputs[:-1]),
                    AssessmentIntegrityError,
                ),
                "hashed_input_draft_mismatch": (
                    draft,
                    replace(
                        prepared,
                        hashed_inputs=(
                            HashedInput(
                                replace(
                                    first_hashed.draft,
                                    selection_reason="Changed input binding.",
                                ),
                                first_hashed.content_hash,
                            ),
                        )
                        + prepared.hashed_inputs[1:],
                    ),
                    AssessmentIntegrityError,
                ),
                "scope_vulnerability_mismatch": (
                    draft,
                    replace(
                        prepared,
                        vulnerability_id=prepared.vulnerability_id + 1,
                    ),
                    AssessmentIntegrityError,
                ),
                "scope_snapshot_mismatch": (
                    draft,
                    replace(
                        prepared,
                        inventory_snapshot_id=prepared.inventory_snapshot_id + 1,
                    ),
                    AssessmentIntegrityError,
                ),
                "draft_inputs_mismatch": (
                    changed_draft,
                    prepared,
                    AssessmentIntegrityError,
                ),
                "draft_policy_mismatch": (
                    policy_draft,
                    prepared,
                    AssessmentIntegrityError,
                ),
            }

        def _explode(*args, **kwargs):
            raise AssertionError(
                "invalid prepared fingerprints must fail closed, not recompute"
            )

        connection = _connection_with_physical_transaction(engine)
        try:
            prepared = AssessmentFingerprintService().prepare_for_draft(
                connection, draft, InputContentHasher()
            )
            cases = _mutate(connection, draft, prepared)
            monkeypatch.setattr(
                AssessmentFingerprintService, "compute_for_draft", _explode
            )
            for name, (case_draft, case_prepared, expected_error) in cases.items():
                root_transaction = connection.get_transaction()
                with pytest.raises(expected_error):
                    AssessmentPersistenceService().persist(
                        connection,
                        case_draft,
                        prepared_fingerprint=case_prepared,
                    )
                assert connection.in_transaction(), name
                assert connection.connection.driver_connection.in_transaction, name
                assert connection.get_transaction() is root_transaction, name
                _assert_no_assessment_writes(connection)

            # A state change after preparation invalidates the fingerprint.
            connection.execute(
                text(
                    "UPDATE vulnerability SET updated_at = :updated WHERE id = :id"
                ),
                {"updated": "2026-01-03T00:00:00.000000Z", "id": data["vulnerability_id"]},
            )
            root_transaction = connection.get_transaction()
            with pytest.raises(AssessmentIntegrityError, match="state changed"):
                AssessmentPersistenceService().persist(
                    connection, draft, prepared_fingerprint=prepared
                )
            assert connection.in_transaction()
            assert connection.get_transaction() is root_transaction
            _assert_no_assessment_writes(connection)
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_prepared_fingerprint_rejects_other_connection_and_new_transaction(tmp_path):
    database = tmp_path / "assessment-prepared-binding.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        draft = _draft(data)
        service = AssessmentFingerprintService()
        hasher = InputContentHasher()

        first_connection = _connection_with_physical_transaction(engine)
        try:
            prepared = service.prepare_for_draft(first_connection, draft, hasher)
            first_connection.rollback()

            second_connection = _connection_with_physical_transaction(engine)
            try:
                root_transaction = second_connection.get_transaction()
                with pytest.raises(
                    AssessmentIntegrityError, match="another connection"
                ):
                    AssessmentPersistenceService().persist(
                        second_connection,
                        draft,
                        prepared_fingerprint=prepared,
                    )
                assert second_connection.in_transaction()
                assert second_connection.get_transaction() is root_transaction
                _assert_no_assessment_writes(second_connection)
                second_connection.rollback()
            finally:
                second_connection.close()

            first_connection.exec_driver_sql("BEGIN IMMEDIATE")
            new_root = first_connection.get_transaction()
            with pytest.raises(
                AssessmentIntegrityError, match="another transaction"
            ):
                AssessmentPersistenceService().persist(
                    first_connection,
                    draft,
                    prepared_fingerprint=prepared,
                )
            assert first_connection.in_transaction()
            assert first_connection.connection.driver_connection.in_transaction
            assert first_connection.get_transaction() is new_root
            _assert_no_assessment_writes(first_connection)
            first_connection.rollback()
        finally:
            first_connection.close()
    finally:
        engine.dispose()


def test_prepared_fingerprint_preserves_caller_nested_savepoint(tmp_path):
    database = tmp_path / "assessment-prepared-savepoint.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)
        draft = _draft(data)
        connection = _connection_with_physical_transaction(engine)
        try:
            prepared = AssessmentFingerprintService().prepare_for_draft(
                connection, draft, InputContentHasher()
            )
            root_transaction = connection.get_transaction()
            savepoint = connection.begin_nested()
            try:
                result = AssessmentPersistenceService().persist(
                    connection, draft, prepared_fingerprint=prepared
                )
                assert result.input_fingerprint == prepared.fingerprint
                assert connection.get_transaction() is root_transaction
                assert savepoint.is_active
                assert _count(connection, "assessment") == 1
                savepoint.rollback()
                assert connection.in_transaction()
                assert connection.connection.driver_connection.in_transaction
                assert connection.get_transaction() is root_transaction
                _assert_no_assessment_writes(connection)
            finally:
                if savepoint.is_active:
                    savepoint.rollback()
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_operational_error_is_typed_and_keeps_database_cause(tmp_path):
    database = tmp_path / "assessment-operational-error.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed(engine)

        class BrokenHasher:
            def hash_input(self, connection, draft, assessment):
                raise OperationalError("SELECT injected", {}, RuntimeError("sqlite unavailable"))

        service = AssessmentPersistenceService(content_hasher=BrokenHasher())
        connection = _connection_with_physical_transaction(engine)
        try:
            with pytest.raises(AssessmentPersistenceError) as exc_info:
                service.persist(connection, _draft(data))
            assert isinstance(exc_info.value.__cause__, OperationalError)
            assert connection.in_transaction()
            assert _count(connection, "assessment") == 0
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()
