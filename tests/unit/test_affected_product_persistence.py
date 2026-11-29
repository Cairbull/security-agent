from dataclasses import dataclass
from unittest.mock import Mock

import pytest
from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError

from security_agent.sources.models import Source, SourceRun
from security_agent.sources.record_store import save_record_revision
from security_agent.vulnerability.affected_product_persistence import (
    AffectedProductEvidenceError,
    AffectedProductExtractionConsistencyError,
    AffectedProductInputError,
    AffectedProductPersistenceService,
    AffectedProductTransactionRequiredError,
)
from security_agent.vulnerability.models import (
    AffectedProductClaim,
    AffectedProductExtraction,
    Vulnerability,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)
from security_agent.vulnerability.nvd_cpe import (
    ClaimParserStatus,
    LogicalContext,
    NvdCpeClaimDraft,
)


@dataclass(frozen=True)
class Evidence:
    source_record_id: int
    revision_id: int
    vulnerability_id: int


def _new_vulnerability(engine) -> int:
    with engine.begin() as connection:
        return connection.execute(
            insert(Vulnerability.__table__).values().returning(Vulnerability.id)
        ).scalar_one()


def _save_revision(engine, external_record_id: str, *, payload: str | None = None):
    with engine.begin() as connection:
        source_id = connection.execute(
            select(Source.id).where(Source.code == "nvd")
        ).scalar_one()
        run_id = connection.execute(
            insert(SourceRun.__table__)
            .values(
                source_id=source_id,
                started_at="2026-01-01T00:00:00Z",
                status="running",
            )
            .returning(SourceRun.id)
        ).scalar_one()
        return save_record_revision(
            connection,
            source_id=source_id,
            source_run_id=run_id,
            external_record_id=external_record_id,
            payload_json=payload or '{"id":"CVE-2026-12345"}',
            observed_at="2026-01-02T00:00:00Z",
        )


def _link_evidence(engine, revision, vulnerability_id: int) -> Evidence:
    with engine.begin() as connection:
        identifier_id = connection.execute(
            select(VulnerabilityIdentifier.id)
            .where(VulnerabilityIdentifier.vulnerability_id == vulnerability_id)
            .limit(1)
        ).scalar_one_or_none()
        if identifier_id is None:
            identifier_id = connection.execute(
                insert(VulnerabilityIdentifier.__table__)
                .values(
                    vulnerability_id=vulnerability_id,
                    namespace="test",
                    value="vuln-{}".format(vulnerability_id),
                )
                .returning(VulnerabilityIdentifier.id)
            ).scalar_one()
        connection.execute(
            insert(VulnerabilitySourceRecord.__table__).values(
                vulnerability_id=vulnerability_id,
                source_record_id=revision.source_record_id,
                source_record_revision_id=revision.revision_id,
                vulnerability_identifier_id=identifier_id,
            )
        )
    return Evidence(
        revision.source_record_id, revision.revision_id, vulnerability_id
    )


def _evidence(engine, external_record_id: str = "nvd-entry") -> Evidence:
    revision = _save_revision(engine, external_record_id)
    vulnerability_id = _new_vulnerability(engine)
    return _link_evidence(engine, revision, vulnerability_id)


def _draft(
    locator: str = "/configurations/0/nodes/0/cpeMatch/0",
    status: ClaimParserStatus = ClaimParserStatus.PARSED,
) -> NvdCpeClaimDraft:
    return NvdCpeClaimDraft(
        vendor="ExampleVendor",
        product="ExampleProduct",
        vulnerable=False,
        cpe_2_3="cpe:2.3:a:ExampleVendor:ExampleProduct:1.2:*:*:en:*:*:*:*",
        version_scheme="cpe-2.3",
        version_expression="1.2",
        lower_version="1.0",
        lower_inclusive=True,
        upper_version="2.0",
        upper_inclusive=False,
        parser_status=status,
        source_locator=locator,
        logical_context=LogicalContext(
            configuration_index=0,
            configuration_operator="OR",
            configuration_operator_present=True,
            configuration_negate=False,
            configuration_negate_present=True,
            node_index=0,
            node_operator="AND",
            node_negate=None,
            node_negate_present=False,
            cpe_match_index=0,
            match_criteria_id="01234567-89ab-cdef-0123-456789abcdef",
            match_criteria_id_present=True,
        ),
    )


def _persist(engine, evidence: Evidence, claims, *, code="nvd-cpe", version="1"):
    with engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        result = AffectedProductPersistenceService().persist(
            connection,
            source_record_id=evidence.source_record_id,
            source_record_revision_id=evidence.revision_id,
            vulnerability_id=evidence.vulnerability_id,
            extractor_code=code,
            extractor_version=version,
            claims=claims,
        )
        connection.commit()
        return result


@pytest.mark.parametrize("status", list(ClaimParserStatus))
def test_persist_maps_claim_draft_and_all_parser_statuses(inventory_engine, status):
    evidence = _evidence(inventory_engine)
    result = _persist(inventory_engine, evidence, [_draft(status=status)])

    with inventory_engine.connect() as connection:
        extraction = connection.execute(
            select(AffectedProductExtraction.__table__).where(
                AffectedProductExtraction.id == result.extraction_id
            )
        ).mappings().one()
        claim = connection.execute(
            select(AffectedProductClaim.__table__).where(
                AffectedProductClaim.extraction_id == result.extraction_id
            )
        ).mappings().one()

    assert result.created is True
    assert result.reused is False
    assert result.claims_count == extraction["claims_count"] == 1
    assert extraction["status"] == "completed"
    assert claim["vulnerability_id"] == evidence.vulnerability_id
    assert claim["source_record_id"] == evidence.source_record_id
    assert claim["source_record_revision_id"] == evidence.revision_id
    assert claim["vendor"] == "ExampleVendor"
    assert claim["product"] == "ExampleProduct"
    assert claim["vulnerable"] is False
    assert claim["cpe_2_3"] == _draft().cpe_2_3
    assert claim["version_scheme"] == "cpe-2.3"
    assert claim["version_expression"] == "1.2"
    assert claim["lower_version"] == "1.0"
    assert claim["lower_inclusive"] is True
    assert claim["upper_version"] == "2.0"
    assert claim["upper_inclusive"] is False
    assert claim["ecosystem"] is None
    assert claim["package_identifier"] is None
    assert claim["fixed_versions"] is None
    assert claim["parser_status"] == status.value
    assert claim["source_locator"] == _draft().source_locator
    assert claim["configuration_context"] == _draft().logical_context.to_json_dict()


def test_persist_accepts_empty_result(inventory_engine):
    evidence = _evidence(inventory_engine)

    result = _persist(inventory_engine, evidence, [])

    assert result.created is True
    assert result.claims_count == 0
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(AffectedProductClaim.id).where(
                AffectedProductClaim.extraction_id == result.extraction_id
            )
        ).all() == []


def test_existing_key_is_reused_without_comparing_or_rewriting_drafts(inventory_engine):
    evidence = _evidence(inventory_engine)
    first = _persist(inventory_engine, evidence, [_draft()])

    repeated = _persist(inventory_engine, evidence, [])

    assert repeated.extraction_id == first.extraction_id
    assert repeated.claims_count == 1
    assert repeated.created is False
    assert repeated.reused is True
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(AffectedProductClaim.id).where(
                AffectedProductClaim.extraction_id == first.extraction_id
            )
        ).all() != []


def test_idempotency_key_varies_by_revision_code_and_version(inventory_engine):
    first_revision = _save_revision(inventory_engine, "revisioned")
    vulnerability_id = _new_vulnerability(inventory_engine)
    first_evidence = _link_evidence(inventory_engine, first_revision, vulnerability_id)
    second_revision = _save_revision(
        inventory_engine, "revisioned", payload='{"id":"CVE-2026-12345","v":2}'
    )
    second_evidence = _link_evidence(inventory_engine, second_revision, vulnerability_id)

    first = _persist(inventory_engine, first_evidence, [])
    revision_variant = _persist(inventory_engine, second_evidence, [])
    version_variant = _persist(inventory_engine, first_evidence, [], version="2")
    code_variant = _persist(inventory_engine, first_evidence, [], code="other-cpe")

    assert len(
        {
            first.extraction_id,
            revision_variant.extraction_id,
            version_variant.extraction_id,
            code_variant.extraction_id,
        }
    ) == 4


def test_persist_rejects_missing_or_mismatched_correlation_evidence(inventory_engine):
    evidence = _evidence(inventory_engine, "evidence-entry")
    other_vulnerability_id = _new_vulnerability(inventory_engine)

    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        with pytest.raises(AffectedProductEvidenceError):
            AffectedProductPersistenceService().persist(
                connection,
                source_record_id=evidence.source_record_id,
                source_record_revision_id=evidence.revision_id,
                vulnerability_id=other_vulnerability_id,
                extractor_code="nvd-cpe",
                extractor_version="1",
                claims=[],
            )
        connection.rollback()


def test_persist_rejects_revision_from_another_source_record(inventory_engine):
    first = _evidence(inventory_engine, "first-record")
    second = _evidence(inventory_engine, "second-record")

    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        with pytest.raises(AffectedProductEvidenceError):
            AffectedProductPersistenceService().persist(
                connection,
                source_record_id=first.source_record_id,
                source_record_revision_id=second.revision_id,
                vulnerability_id=first.vulnerability_id,
                extractor_code="nvd-cpe",
                extractor_version="1",
                claims=[],
            )
        connection.rollback()


def test_persist_detects_existing_claim_count_mismatch(inventory_engine):
    evidence = _evidence(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            insert(AffectedProductExtraction.__table__).values(
                source_record_id=evidence.source_record_id,
                source_record_revision_id=evidence.revision_id,
                extractor_code="nvd-cpe",
                extractor_version="1",
                status="completed",
                claims_count=1,
                completed_at="2026-01-03T00:00:00Z",
                created_at="2026-01-03T00:00:00Z",
            )
        )

    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        with pytest.raises(AffectedProductExtractionConsistencyError):
            AffectedProductPersistenceService().persist(
                connection,
                source_record_id=evidence.source_record_id,
                source_record_revision_id=evidence.revision_id,
                vulnerability_id=evidence.vulnerability_id,
                extractor_code="nvd-cpe",
                extractor_version="1",
                claims=[],
            )
        connection.rollback()


def test_duplicate_locator_integrity_error_propagates_and_rolls_back_savepoint(
    inventory_engine,
):
    evidence = _evidence(inventory_engine)
    duplicate_drafts = [_draft(), _draft()]

    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        with pytest.raises(IntegrityError):
            AffectedProductPersistenceService().persist(
                connection,
                source_record_id=evidence.source_record_id,
                source_record_revision_id=evidence.revision_id,
                vulnerability_id=evidence.vulnerability_id,
                extractor_code="nvd-cpe",
                extractor_version="1",
                claims=duplicate_drafts,
            )
        assert connection.in_transaction()
        assert connection.connection.driver_connection.in_transaction
        assert connection.execute(
            select(AffectedProductExtraction.id)
        ).all() == []
        assert connection.execute(select(AffectedProductClaim.id)).all() == []
        connection.rollback()


def test_persist_requires_active_physical_transaction(inventory_engine):
    evidence = _evidence(inventory_engine)
    with inventory_engine.connect() as connection:
        with connection.begin():
            assert connection.in_transaction()
            assert not connection.connection.driver_connection.in_transaction
            with pytest.raises(AffectedProductTransactionRequiredError):
                AffectedProductPersistenceService().persist(
                    connection,
                    source_record_id=evidence.source_record_id,
                    source_record_revision_id=evidence.revision_id,
                    vulnerability_id=evidence.vulnerability_id,
                    extractor_code="nvd-cpe",
                    extractor_version="1",
                    claims=[],
                )


def test_persist_rejects_non_sqlite_backend():
    connection = Mock()
    connection.dialect.name = "postgresql"

    with pytest.raises(AffectedProductTransactionRequiredError):
        AffectedProductPersistenceService().persist(
            connection,
            source_record_id=1,
            source_record_revision_id=1,
            vulnerability_id=1,
            extractor_code="nvd-cpe",
            extractor_version="1",
            claims=[],
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"source_record_id": 0},
        {"source_record_revision_id": True},
        {"vulnerability_id": -1},
        {"extractor_code": " "},
        {"extractor_version": " "},
        {"claims": [object()]},
    ],
)
def test_persist_rejects_invalid_arguments_without_database_changes(
    inventory_engine, overrides
):
    evidence = _evidence(inventory_engine)
    arguments = {
        "source_record_id": evidence.source_record_id,
        "source_record_revision_id": evidence.revision_id,
        "vulnerability_id": evidence.vulnerability_id,
        "extractor_code": "nvd-cpe",
        "extractor_version": "1",
        "claims": [],
    }
    arguments.update(overrides)

    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        with pytest.raises(AffectedProductInputError):
            AffectedProductPersistenceService().persist(connection, **arguments)
        connection.rollback()
