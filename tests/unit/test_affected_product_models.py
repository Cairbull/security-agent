import pytest
from sqlalchemy import delete, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from security_agent.sources.models import Source, SourceRun
from security_agent.sources.record_store import save_record_revision
from security_agent.vulnerability.models import (
    AffectedProductClaim,
    AffectedProductExtraction,
    Vulnerability,
)


def _save_revision(
    engine, external_record_id, payload_json='{"id":"CVE-2026-12345"}'
):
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
            payload_json=payload_json,
            observed_at="2026-01-02T00:00:00Z",
        )


def _create_parents(
    engine,
    *,
    external_record_id="record-1",
    extractor_version="1",
    claims_count=0,
):
    revision = _save_revision(engine, external_record_id)
    with Session(engine) as session:
        vulnerability = Vulnerability()
        session.add(vulnerability)
        session.flush()
        extraction = AffectedProductExtraction(
            source_record_id=revision.source_record_id,
            source_record_revision_id=revision.revision_id,
            extractor_code="nvd-cpe",
            extractor_version=extractor_version,
            status="completed",
            claims_count=claims_count,
            completed_at="2026-01-03T00:00:00Z",
        )
        session.add(extraction)
        session.flush()
        if claims_count:
            session.add(
                _claim(
                    revision,
                    vulnerability.id,
                    extraction.id,
                )
            )
        session.commit()
        return revision, vulnerability.id, extraction.id


def _claim(revision, vulnerability_id, extraction_id, **values):
    fields = {
        "vulnerability_id": vulnerability_id,
        "source_record_id": revision.source_record_id,
        "source_record_revision_id": revision.revision_id,
        "extraction_id": extraction_id,
        "parser_status": "parsed",
        "source_locator": "/configurations/0/nodes/0/cpeMatch/0",
    }
    fields.update(values)
    return AffectedProductClaim(**fields)


@pytest.mark.parametrize("parser_status", ["parsed", "incomplete", "unsupported"])
def test_claim_accepts_each_supported_parser_status(
    inventory_engine, parser_status
):
    revision, vulnerability_id, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        claim = _claim(
            revision,
            vulnerability_id,
            extraction_id,
            parser_status=parser_status,
        )
        session.add(claim)
        session.commit()
        assert claim.id is not None


def test_claim_supports_nullable_product_and_version_details(inventory_engine):
    revision, vulnerability_id, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        claim = _claim(revision, vulnerability_id, extraction_id)
        session.add(claim)
        session.commit()
        assert claim.vendor is None
        assert claim.product is None
        assert claim.version_expression is None
        assert claim.fixed_versions is None
        assert claim.vulnerable is None
        assert claim.ecosystem is None


@pytest.mark.parametrize("vulnerable", [True, False, None])
def test_claim_preserves_vulnerable_tristate_and_ecosystem(
    inventory_engine, vulnerable
):
    revision, vulnerability_id, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        claim = _claim(
            revision,
            vulnerability_id,
            extraction_id,
            vulnerable=vulnerable,
            ecosystem="npm",
        )
        session.add(claim)
        session.commit()
        assert claim.vulnerable is vulnerable
        assert claim.ecosystem == "npm"


def test_claim_preserves_version_strings_and_boundary_inclusiveness(inventory_engine):
    revision, vulnerability_id, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        claim = _claim(
            revision,
            vulnerability_id,
            extraction_id,
            version_scheme="cpe",
            version_expression="1.0 through 2.0, excluding 2.0",
            lower_version="1.0",
            lower_inclusive=True,
            upper_version="2.0",
            upper_inclusive=False,
            fixed_versions=["2.1", "3.0"],
        )
        session.add(claim)
        session.commit()
        assert claim.lower_version == "1.0"
        assert claim.lower_inclusive is True
        assert claim.upper_version == "2.0"
        assert claim.upper_inclusive is False
        assert claim.fixed_versions == ["2.1", "3.0"]


@pytest.mark.parametrize(
    "field,value",
    [("parser_status", "failed"), ("source_locator", "  ")],
)
def test_invalid_claim_status_or_locator_is_rejected(inventory_engine, field, value):
    revision, vulnerability_id, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        claim = _claim(revision, vulnerability_id, extraction_id, **{field: value})
        session.add(claim)
        with pytest.raises(IntegrityError):
            session.commit()


def test_boundary_inclusiveness_requires_its_version(inventory_engine):
    revision, vulnerability_id, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        session.add(
            _claim(
                revision,
                vulnerability_id,
                extraction_id,
                lower_version=None,
                lower_inclusive=True,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()


def test_claim_must_match_its_extraction_revision_and_record(inventory_engine):
    first, vulnerability_id, first_extraction_id = _create_parents(
        inventory_engine, external_record_id="first"
    )
    second, _, _ = _create_parents(
        inventory_engine, external_record_id="second", extractor_version="2"
    )
    with Session(inventory_engine) as session:
        session.add(
            _claim(
                second,
                vulnerability_id,
                first_extraction_id,
                source_locator="/different/revision",
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()


def test_claim_requires_existing_vulnerability(inventory_engine):
    revision, _, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        session.add(_claim(revision, 999999, extraction_id))
        with pytest.raises(IntegrityError):
            session.commit()


def test_claim_locator_cannot_be_duplicated_within_extraction(inventory_engine):
    revision, vulnerability_id, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        session.add_all(
            [
                _claim(revision, vulnerability_id, extraction_id),
                _claim(revision, vulnerability_id, extraction_id),
            ]
        )
        with pytest.raises(IntegrityError):
            session.commit()


def test_same_locator_is_allowed_for_different_vulnerabilities(inventory_engine):
    revision, first_vulnerability_id, extraction_id = _create_parents(
        inventory_engine
    )
    with Session(inventory_engine) as session:
        second_vulnerability = Vulnerability()
        session.add(second_vulnerability)
        session.flush()
        session.add_all(
            [
                _claim(revision, first_vulnerability_id, extraction_id),
                _claim(revision, second_vulnerability.id, extraction_id),
            ]
        )
        session.commit()
        claims = session.scalars(
            select(AffectedProductClaim).where(
                AffectedProductClaim.extraction_id == extraction_id,
                AffectedProductClaim.source_locator
                == "/configurations/0/nodes/0/cpeMatch/0",
            )
        ).all()
        assert {claim.vulnerability_id for claim in claims} == {
            first_vulnerability_id,
            second_vulnerability.id,
        }


def test_extraction_allows_completed_zero_claim_result(inventory_engine):
    revision, _, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        extraction = session.get(AffectedProductExtraction, extraction_id)
        assert extraction is not None
        assert extraction.status == "completed"
        assert extraction.claims_count == 0
        assert session.scalars(
            select(AffectedProductClaim).where(
                AffectedProductClaim.source_record_revision_id == revision.revision_id
            )
        ).all() == []


def test_extraction_key_is_unique_per_revision_and_extractor_version(
    inventory_engine,
):
    revision, _, _ = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        session.add(
            AffectedProductExtraction(
                source_record_id=revision.source_record_id,
                source_record_revision_id=revision.revision_id,
                extractor_code="nvd-cpe",
                extractor_version="1",
                status="completed",
                claims_count=0,
                completed_at="2026-01-04T00:00:00Z",
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()


@pytest.mark.parametrize(
    "values",
    [
        {"status": "failed"},
        {"status": "processing"},
        {"claims_count": -1},
        {"extractor_code": " "},
        {"extractor_version": " "},
    ],
)
def test_invalid_extraction_state_is_rejected(inventory_engine, values):
    revision, _, _ = _create_parents(inventory_engine)
    fields = {
        "source_record_id": revision.source_record_id,
        "source_record_revision_id": revision.revision_id,
        "extractor_code": "another-extractor",
        "extractor_version": "1",
        "status": "completed",
        "claims_count": 0,
        "completed_at": "2026-01-04T00:00:00Z",
    }
    fields.update(values)
    with Session(inventory_engine) as session:
        session.add(AffectedProductExtraction(**fields))
        with pytest.raises(IntegrityError):
            session.commit()


def test_new_revision_and_extractor_version_have_independent_results(inventory_engine):
    first, _, first_extraction_id = _create_parents(
        inventory_engine,
        external_record_id="revisioned",
        extractor_version="1",
        claims_count=1,
    )
    second = _save_revision(
        inventory_engine,
        "revisioned",
        payload_json='{"id":"CVE-2026-12345","changed":true}',
    )
    with Session(inventory_engine) as session:
        second_revision_result = AffectedProductExtraction(
            source_record_id=second.source_record_id,
            source_record_revision_id=second.revision_id,
            extractor_code="nvd-cpe",
            extractor_version="1",
            status="completed",
            claims_count=0,
            completed_at="2026-01-05T00:00:00Z",
        )
        new_extractor_version = AffectedProductExtraction(
            source_record_id=first.source_record_id,
            source_record_revision_id=first.revision_id,
            extractor_code="nvd-cpe",
            extractor_version="2",
            status="completed",
            claims_count=0,
            completed_at="2026-01-05T00:00:00Z",
        )
        session.add_all([second_revision_result, new_extractor_version])
        other_extractor = AffectedProductExtraction(
            source_record_id=first.source_record_id,
            source_record_revision_id=first.revision_id,
            extractor_code="alternate-nvd-cpe",
            extractor_version="1",
            status="completed",
            claims_count=0,
            completed_at="2026-01-05T00:00:00Z",
        )
        session.add(other_extractor)
        session.commit()
        assert second_revision_result.id != first_extraction_id
        assert second_revision_result.source_record_revision_id == second.revision_id
        assert new_extractor_version.source_record_revision_id == first.revision_id
        assert other_extractor.id != first_extraction_id
        assert other_extractor.extractor_code == "alternate-nvd-cpe"
        assert session.scalar(
            select(AffectedProductClaim.id).where(
                AffectedProductClaim.extraction_id == first_extraction_id
            )
        ) is not None


def test_claims_and_extraction_rollback_together_in_caller_transaction(
    inventory_engine,
):
    revision = _save_revision(inventory_engine, "atomic")
    with Session(inventory_engine) as session:
        vulnerability = Vulnerability()
        session.add(vulnerability)
        session.flush()
        with pytest.raises(RuntimeError, match="simulated persistence failure"):
            with session.begin_nested():
                extraction = AffectedProductExtraction(
                    source_record_id=revision.source_record_id,
                    source_record_revision_id=revision.revision_id,
                    extractor_code="nvd-cpe",
                    extractor_version="1",
                    status="completed",
                    claims_count=1,
                    completed_at="2026-01-06T00:00:00Z",
                )
                session.add(extraction)
                session.flush()
                session.add(
                    _claim(revision, vulnerability.id, extraction.id)
                )
                session.flush()
                raise RuntimeError("simulated persistence failure")
        session.rollback()

    with Session(inventory_engine) as session:
        assert session.scalars(select(AffectedProductExtraction)).all() == []
        assert session.scalars(select(AffectedProductClaim)).all() == []


@pytest.mark.parametrize("operation", ["update", "delete"])
def test_claim_and_extraction_are_append_only(inventory_engine, operation):
    revision, vulnerability_id, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        claim = _claim(revision, vulnerability_id, extraction_id)
        session.add(claim)
        session.commit()
        claim_id = claim.id

    with inventory_engine.begin() as connection:
        extraction_stmt = (
            update(AffectedProductExtraction.__table__)
            .where(AffectedProductExtraction.id == extraction_id)
            .values(claims_count=1)
            if operation == "update"
            else delete(AffectedProductExtraction.__table__).where(
                AffectedProductExtraction.id == extraction_id
            )
        )
        with pytest.raises(IntegrityError):
            connection.execute(extraction_stmt)

    with inventory_engine.begin() as connection:
        claim_stmt = (
            update(AffectedProductClaim.__table__)
            .where(AffectedProductClaim.id == claim_id)
            .values(product="changed")
            if operation == "update"
            else delete(AffectedProductClaim.__table__).where(
                AffectedProductClaim.id == claim_id
            )
        )
        with pytest.raises(IntegrityError):
            connection.execute(claim_stmt)


def test_insert_or_replace_cannot_mutate_claim_or_extraction(inventory_engine):
    revision, vulnerability_id, extraction_id = _create_parents(inventory_engine)
    with Session(inventory_engine) as session:
        claim = _claim(revision, vulnerability_id, extraction_id)
        session.add(claim)
        session.commit()
        claim_id = claim.id

    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError, match="affected product extractions are immutable"):
            connection.execute(
                insert(AffectedProductExtraction.__table__)
                .values(
                    id=extraction_id,
                    source_record_id=revision.source_record_id,
                    source_record_revision_id=revision.revision_id,
                    extractor_code="nvd-cpe",
                    extractor_version="1",
                    status="completed",
                    claims_count=0,
                    completed_at="2026-01-07T00:00:00Z",
                    created_at="2026-01-07T00:00:00Z",
                )
                .prefix_with("OR REPLACE")
            )

    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError, match="affected product claims are immutable"):
            connection.execute(
                insert(AffectedProductClaim.__table__)
                .values(
                    id=claim_id,
                    vulnerability_id=vulnerability_id,
                    source_record_id=revision.source_record_id,
                    source_record_revision_id=revision.revision_id,
                    extraction_id=extraction_id,
                    parser_status="parsed",
                    source_locator="/configurations/0/nodes/0/cpeMatch/0",
                    created_at="2026-01-07T00:00:00Z",
                )
                .prefix_with("OR REPLACE")
            )
