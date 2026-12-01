from sqlalchemy import insert, select, text
from sqlalchemy.exc import IntegrityError
import pytest

from security_agent.sources.models import Source, SourceRun
from security_agent.sources.record_store import save_record_revision
from security_agent.vulnerability.affected_product_persistence import (
    AffectedProductEvidenceError,
    AffectedProductPersistenceService,
)
from security_agent.vulnerability.models import (
    AffectedProductClaim,
    AffectedProductExtraction,
    Vulnerability,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)
from security_agent.vulnerability.nvd_cpe import NvdCpeExtractor


def _seed(engine, external_record_id="nvd-persistence", *, vulnerability_id=None):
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
        revision = save_record_revision(
            connection,
            source_id=source_id,
            source_run_id=run_id,
            external_record_id=external_record_id,
            payload_json='{"id":"CVE-2026-98765"}',
            observed_at="2026-01-02T00:00:00Z",
        )
        if vulnerability_id is None:
            vulnerability_id = connection.execute(
                insert(Vulnerability.__table__).values().returning(Vulnerability.id)
            ).scalar_one()
            identifier_id = connection.execute(
                insert(VulnerabilityIdentifier.__table__)
                .values(
                    vulnerability_id=vulnerability_id,
                    namespace="test",
                    value="vulnerability-{}".format(vulnerability_id),
                )
                .returning(VulnerabilityIdentifier.id)
            ).scalar_one()
        else:
            identifier_id = connection.execute(
                select(VulnerabilityIdentifier.id)
                .where(VulnerabilityIdentifier.vulnerability_id == vulnerability_id)
                .limit(1)
            ).scalar_one()
        connection.execute(
            insert(VulnerabilitySourceRecord.__table__).values(
                vulnerability_id=vulnerability_id,
                source_record_id=revision.source_record_id,
                source_record_revision_id=revision.revision_id,
                vulnerability_identifier_id=identifier_id,
            )
        )
    return revision.source_record_id, revision.revision_id, vulnerability_id


def _draft(locator="/configurations/0/nodes/0/cpeMatch/0"):
    return AffectedProductClaimDraft(
        vendor="vendor",
        product="product",
        vulnerable=True,
        cpe_2_3="cpe:2.3:a:vendor:product:1:*:*:en:*:*:*:*",
        ecosystem="npm",
        package_identifier="@example/product",
        version_scheme="cpe-2.3",
        version_expression="1",
        lower_version=None,
        lower_inclusive=None,
        upper_version="3",
        upper_inclusive=False,
        fixed_versions=("3.1", "3.2"),
        parser_status=ClaimParserStatus.INCOMPLETE,
        source_locator=locator,
        configuration_context={
            "source": "integration-test",
            "context": [{"operator": "AND", "values": ["first", "second"]}],
        },
    )


def _persist(connection, evidence, claims, *, code="nvd-cpe", version="1"):
    return AffectedProductPersistenceService().persist(
        connection,
        source_record_id=evidence[0],
        source_record_revision_id=evidence[1],
        vulnerability_id=evidence[2],
        extractor_code=code,
        extractor_version=version,
        claims=claims,
    )


def test_integration_creates_extraction_and_claim_from_migrated_schema(
    inventory_engine,
):
    evidence = _seed(inventory_engine)

    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        result = _persist(connection, evidence, [_draft()])
        connection.commit()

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
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1

    assert extraction["status"] == "completed"
    assert extraction["claims_count"] == 1
    assert claim["vulnerability_id"] == evidence[2]
    assert claim["source_record_id"] == evidence[0]
    assert claim["source_record_revision_id"] == evidence[1]
    assert claim["parser_status"] == "incomplete"
    assert claim["ecosystem"] == "npm"
    assert claim["package_identifier"] == "@example/product"
    assert claim["fixed_versions"] == ["3.1", "3.2"]
    assert claim["configuration_context"] == {
        "source": "integration-test",
        "context": [{"operator": "AND", "values": ["first", "second"]}],
    }


def test_integration_preserves_nvd_configuration_context_shape(inventory_engine):
    evidence = _seed(inventory_engine)
    payload = {
        "configurations": [
            {
                "operator": "AND",
                "negate": False,
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": True,
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:vendor:product:1:*:*:en:*:*:*:*",
                                "matchCriteriaId": "01234567-89ab-cdef-0123-456789abcdef",
                            }
                        ],
                    }
                ],
            }
        ]
    }
    draft = NvdCpeExtractor().extract(payload).claims[0]
    expected_context = {
        "configuration_index": 0,
        "node_index": 0,
        "node_operator": "OR",
        "cpe_match_index": 0,
        "configuration_operator": "AND",
        "configuration_negate": False,
        "node_negate": True,
        "match_criteria_id": "01234567-89ab-cdef-0123-456789abcdef",
    }

    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        result = _persist(connection, evidence, [draft])
        connection.commit()

    with inventory_engine.connect() as connection:
        saved_context = connection.execute(
            select(AffectedProductClaim.configuration_context).where(
                AffectedProductClaim.extraction_id == result.extraction_id
            )
        ).scalar_one()

    assert draft.configuration_context == expected_context
    assert saved_context == expected_context


def test_integration_repeat_does_not_create_duplicate_rows(inventory_engine):
    evidence = _seed(inventory_engine)
    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        first = _persist(connection, evidence, [_draft()])
        connection.commit()
    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        repeated = _persist(connection, evidence, [])
        connection.commit()

    assert repeated.extraction_id == first.extraction_id
    assert repeated.reused is True
    assert repeated.claims_count == 1
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(AffectedProductExtraction.id)
        ).all() == [(first.extraction_id,)]
        assert len(connection.execute(
            select(AffectedProductClaim.id).where(
                AffectedProductClaim.extraction_id == first.extraction_id
            )
        ).all()) == 1


def test_integration_persists_successful_empty_extraction(inventory_engine):
    evidence = _seed(inventory_engine)
    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        result = _persist(connection, evidence, [])
        connection.commit()

    assert result.created is True
    assert result.claims_count == 0
    with inventory_engine.connect() as connection:
        extraction = connection.execute(
            select(AffectedProductExtraction.__table__).where(
                AffectedProductExtraction.id == result.extraction_id
            )
        ).mappings().one()
        assert extraction["status"] == "completed"
        assert extraction["claims_count"] == 0
        assert connection.execute(
            select(AffectedProductClaim.id).where(
                AffectedProductClaim.extraction_id == result.extraction_id
            )
        ).all() == []


def test_integration_failure_after_first_claim_rolls_back_savepoint(inventory_engine):
    evidence = _seed(inventory_engine)
    with inventory_engine.connect() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER fail_second_test_claim BEFORE INSERT ON affected_product_claim "
            "WHEN NEW.source_locator LIKE '%/1' BEGIN "
            "SELECT RAISE(ABORT, 'injected claim persistence failure'); END"
        )
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            with pytest.raises(IntegrityError, match="injected claim persistence failure"):
                _persist(
                    connection,
                    evidence,
                    [_draft("/match/0"), _draft("/match/1")],
                )
            assert connection.in_transaction()
            assert connection.connection.driver_connection.in_transaction
            assert connection.execute(
                select(AffectedProductExtraction.id)
            ).all() == []
            assert connection.execute(select(AffectedProductClaim.id)).all() == []
        finally:
            connection.rollback()


def test_integration_outer_rollback_removes_successful_savepoint_writes(
    inventory_engine,
):
    evidence = _seed(inventory_engine)
    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        result = _persist(connection, evidence, [_draft()])
        assert connection.execute(
            select(AffectedProductClaim.id).where(
                AffectedProductClaim.extraction_id == result.extraction_id
            )
        ).all() != []
        connection.rollback()

    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(AffectedProductExtraction.id)
        ).all() == []
        assert connection.execute(select(AffectedProductClaim.id)).all() == []


def test_integration_requires_exact_vulnerability_source_record_evidence(
    inventory_engine,
):
    evidence = _seed(inventory_engine)
    other_vulnerability_id = _seed(inventory_engine, "other-nvd-entry")[2]

    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            with pytest.raises(AffectedProductEvidenceError):
                _persist(
                    connection,
                    (evidence[0], evidence[1], other_vulnerability_id),
                    [],
                )
        finally:
            connection.rollback()


def test_integration_append_only_triggers_reject_updates(inventory_engine):
    evidence = _seed(inventory_engine)
    with inventory_engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        result = _persist(connection, evidence, [_draft()])
        connection.commit()

    with inventory_engine.begin() as connection:
        try:
            connection.execute(
                text(
                    "UPDATE affected_product_extraction SET claims_count=0 WHERE id=:id"
                ),
                {"id": result.extraction_id},
            )
        except IntegrityError:
            pass
        else:
            raise AssertionError("Extraction append-only trigger did not reject update")

    with inventory_engine.connect() as connection:
        claim_id = connection.execute(
            select(AffectedProductClaim.id).where(
                AffectedProductClaim.extraction_id == result.extraction_id
            )
        ).scalar_one()
    with inventory_engine.begin() as connection:
        try:
            connection.execute(
                text("DELETE FROM affected_product_claim WHERE id=:id"),
                {"id": claim_id},
            )
        except IntegrityError:
            pass
        else:
            raise AssertionError("Claim append-only trigger did not reject delete")
