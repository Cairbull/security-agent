from hashlib import sha256

import pytest
from sqlalchemy import insert, select

from security_agent.assessment.claim_selection import (
    ClaimSelectionIntegrityError,
    ClaimSelectionPolicy,
)
from security_agent.assessment.selection import SelectionStatus
from security_agent.sources.models import (
    Source,
    SourceRecord,
    SourceRecordRevision,
    SourceRun,
)
from security_agent.vulnerability.models import (
    AffectedProductClaim,
    AffectedProductExtraction,
    Vulnerability,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)


NOW = "2026-02-03T04:05:06.123456Z"
EXTRACTOR = "test-extractor"
VERSION = "1.0"


def _create_vulnerability(connection, *, token):
    vulnerability_id = connection.execute(
        insert(Vulnerability.__table__)
        .values(created_at=NOW, updated_at=NOW)
        .returning(Vulnerability.id)
    ).scalar_one()
    identifier_id = connection.execute(
        insert(VulnerabilityIdentifier.__table__)
        .values(
            vulnerability_id=vulnerability_id,
            namespace="cve",
            value="CVE-2026-{}".format(token),
            created_at=NOW,
        )
        .returning(VulnerabilityIdentifier.id)
    ).scalar_one()
    return vulnerability_id, identifier_id


def _create_record(connection, *, source_id, vulnerability_id, identifier_id, external_id, revisions):
    source_record_id = connection.execute(
        insert(SourceRecord.__table__)
        .values(source_id=source_id, external_record_id=external_id, created_at=NOW)
        .returning(SourceRecord.id)
    ).scalar_one()
    run_id = connection.execute(
        insert(SourceRun.__table__)
        .values(
            source_id=source_id,
            started_at=NOW,
            finished_at=NOW,
            status="succeeded",
            records_received=len(revisions),
            records_processed=len(revisions),
            records_created=len(revisions),
            records_updated=0,
        )
        .returning(SourceRun.id)
    ).scalar_one()

    revision_ids = {}
    for number in revisions:
        digest = sha256("{}:{}".format(external_id, number).encode()).hexdigest()
        revision_ids[number] = connection.execute(
            insert(SourceRecordRevision.__table__)
            .values(
                source_record_id=source_record_id,
                source_run_id=run_id,
                source_id=source_id,
                revision_number=number,
                content_hash=digest,
                hash_scheme="json-canonical-v1",
                payload_json='{"revision":%d}' % number,
                observed_at=NOW,
            )
            .returning(SourceRecordRevision.id)
        ).scalar_one()

    connection.execute(
        insert(VulnerabilitySourceRecord.__table__).values(
            vulnerability_id=vulnerability_id,
            source_record_id=source_record_id,
            source_record_revision_id=revision_ids[min(revisions)],
            vulnerability_identifier_id=identifier_id,
            created_at=NOW,
        )
    )
    return source_record_id, revision_ids


def _create_extraction(
    connection,
    *,
    source_record_id,
    revision_id,
    extractor_code=EXTRACTOR,
    extractor_version=VERSION,
    claims_count=0,
):
    return connection.execute(
        insert(AffectedProductExtraction.__table__)
        .values(
            source_record_id=source_record_id,
            source_record_revision_id=revision_id,
            extractor_code=extractor_code,
            extractor_version=extractor_version,
            status="completed",
            claims_count=claims_count,
            completed_at=NOW,
            created_at=NOW,
        )
        .returning(AffectedProductExtraction.id)
    ).scalar_one()


def _create_claim(connection, *, vulnerability_id, source_record_id, revision_id, extraction_id, locator):
    return connection.execute(
        insert(AffectedProductClaim.__table__)
        .values(
            vulnerability_id=vulnerability_id,
            source_record_id=source_record_id,
            source_record_revision_id=revision_id,
            extraction_id=extraction_id,
            vendor="vendor",
            product="product",
            vulnerable=True,
            parser_status="parsed",
            source_locator=locator,
            configuration_context={"path": ["configuration", 0]},
            fixed_versions=["2.0", "3.0"],
            created_at=NOW,
        )
        .returning(AffectedProductClaim.id)
    ).scalar_one()


def _seed_vulnerability(engine):
    with engine.begin() as connection:
        source_id = connection.execute(
            select(Source.id).where(Source.code == "nvd")
        ).scalar_one()
        vulnerability_id, identifier_id = _create_vulnerability(connection, token="10001")
        return source_id, vulnerability_id, identifier_id


def _select(engine, vulnerability_id, *, extractor_code=EXTRACTOR, extractor_version=VERSION):
    with engine.connect() as connection:
        with connection.begin():
            return ClaimSelectionPolicy().select(
                connection,
                vulnerability_id=vulnerability_id,
                extractor_code=extractor_code,
                extractor_version=extractor_version,
            )


def test_selects_highest_revision_number_even_when_its_id_is_lower(inventory_engine):
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-revision-order",
            revisions=(2, 1),
        )
        assert revisions[2] < revisions[1]
        old_extraction = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=1
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=old_extraction,
            locator="/old",
        )
        current_extraction = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[2], claims_count=1
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[2],
            extraction_id=current_extraction,
            locator="/current",
        )
        # The correlation link records the Revision that supplied identifier
        # evidence. Claim Selection independently selects the latest Revision.
        linked_revision_id = connection.execute(
            select(VulnerabilitySourceRecord.source_record_revision_id).where(
                VulnerabilitySourceRecord.source_record_id == record_id
            )
        ).scalar_one()
        assert linked_revision_id == revisions[1]

    result = _select(inventory_engine, vulnerability_id)
    selected = result.source_records[0]
    assert selected.latest_revision_id == revisions[2]
    assert selected.latest_revision_number == 2
    assert selected.selected_extraction_id == current_extraction
    assert [claim.claim.source_locator for claim in selected.selected_claims] == ["/current"]


def test_requires_exact_latest_revision_and_exact_extractor_pair(inventory_engine):
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-extractor-pair",
            revisions=(1, 2),
        )
        old = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=1
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=old,
            locator="/old-version",
        )
        other_pair = _create_extraction(
            connection,
            source_record_id=record_id,
            revision_id=revisions[2],
            extractor_code=EXTRACTOR,
            extractor_version="2.0",
            claims_count=1,
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[2],
            extraction_id=other_pair,
            locator="/other-pair",
        )

    missing = _select(inventory_engine, vulnerability_id)
    item = missing.source_records[0]
    assert item.selection_status is SelectionStatus.MISSING_EXTRACTION
    assert item.selection_complete is False
    assert item.has_current_claims is False
    assert item.selected_claims == ()

    selected = _select(inventory_engine, vulnerability_id, extractor_version="2.0")
    item = selected.source_records[0]
    assert item.selection_status is SelectionStatus.SELECTED
    assert item.selected_extraction_id == other_pair
    assert [claim.claim.source_locator for claim in item.selected_claims] == ["/other-pair"]


def test_missing_latest_extraction_never_falls_back_to_old_claims(inventory_engine):
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-no-fallback",
            revisions=(1, 2),
        )
        old = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=1
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=old,
            locator="/historical",
        )

    result = _select(inventory_engine, vulnerability_id)
    item = result.source_records[0]
    assert item.latest_revision_number == 2
    assert item.selection_status is SelectionStatus.MISSING_EXTRACTION
    assert item.selection_reason.value == "extraction_missing_for_latest_revision"
    assert not item.selection_complete
    assert not item.has_current_claims
    assert result.selected_claims == ()


def test_completed_empty_is_complete_but_has_no_current_claims(inventory_engine):
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-empty",
            revisions=(1,),
        )
        extraction_id = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=0
        )

    result = _select(inventory_engine, vulnerability_id)
    item = result.source_records[0]
    assert item.selection_status is SelectionStatus.COMPLETED_EMPTY
    assert item.selection_reason.value == "extraction_completed_with_zero_claims"
    assert item.selected_extraction_id == extraction_id
    assert item.selection_complete is True
    assert item.has_current_claims is False
    assert result.selection_complete is True
    assert result.has_current_claims is False


def test_source_records_are_selected_independently_and_result_is_deterministic(inventory_engine):
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        selected_record, selected_revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-a",
            revisions=(1,),
        )
        selected_extraction = _create_extraction(
            connection,
            source_record_id=selected_record,
            revision_id=selected_revisions[1],
            claims_count=1,
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=selected_record,
            revision_id=selected_revisions[1],
            extraction_id=selected_extraction,
            locator="/claim",
        )
        empty_record, empty_revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-b",
            revisions=(1,),
        )
        _create_extraction(
            connection,
            source_record_id=empty_record,
            revision_id=empty_revisions[1],
            claims_count=0,
        )
        missing_record, _ = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-c",
            revisions=(1,),
        )

    first = _select(inventory_engine, vulnerability_id)
    second = _select(inventory_engine, vulnerability_id)
    assert first == second
    assert [item.source_record_id for item in first.source_records] == sorted(
        [selected_record, empty_record, missing_record]
    )
    by_record = {item.source_record_id: item for item in first.source_records}
    assert by_record[selected_record].selection_status is SelectionStatus.SELECTED
    assert by_record[selected_record].has_current_claims
    assert by_record[empty_record].selection_status is SelectionStatus.COMPLETED_EMPTY
    assert by_record[missing_record].selection_status is SelectionStatus.MISSING_EXTRACTION
    assert first.selection_complete is False
    assert first.has_current_claims is True


def test_claim_count_mismatch_is_reported_as_integrity_error(inventory_engine):
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-count-mismatch",
            revisions=(1,),
        )
        extraction_id = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=0
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim",
        )

    with pytest.raises(ClaimSelectionIntegrityError, match="claims_count"):
        _select(inventory_engine, vulnerability_id)


def test_shared_source_record_extraction_selects_claims_per_vulnerability(inventory_engine):
    with inventory_engine.begin() as connection:
        source_id = connection.execute(
            select(Source.id).where(Source.code == "nvd")
        ).scalar_one()
        first_vulnerability_id, first_identifier_id = _create_vulnerability(
            connection, token="20001"
        )
        second_vulnerability_id, second_identifier_id = _create_vulnerability(
            connection, token="20002"
        )
        source_record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=first_vulnerability_id,
            identifier_id=first_identifier_id,
            external_id="shared-source-record",
            revisions=(1,),
        )
        connection.execute(
            insert(VulnerabilitySourceRecord.__table__).values(
                vulnerability_id=second_vulnerability_id,
                source_record_id=source_record_id,
                source_record_revision_id=revisions[1],
                vulnerability_identifier_id=second_identifier_id,
                created_at=NOW,
            )
        )
        extraction_id = _create_extraction(
            connection,
            source_record_id=source_record_id,
            revision_id=revisions[1],
            claims_count=2,
        )
        _create_claim(
            connection,
            vulnerability_id=first_vulnerability_id,
            source_record_id=source_record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim/first-vulnerability",
        )
        _create_claim(
            connection,
            vulnerability_id=second_vulnerability_id,
            source_record_id=source_record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim/second-vulnerability",
        )

    first_result = _select(inventory_engine, first_vulnerability_id)
    second_result = _select(inventory_engine, second_vulnerability_id)

    assert first_result.source_records[0].selected_extraction_id == extraction_id
    assert [claim.claim.source_locator for claim in first_result.selected_claims] == [
        "/claim/first-vulnerability"
    ]
    assert second_result.source_records[0].selected_extraction_id == extraction_id
    assert [claim.claim.source_locator for claim in second_result.selected_claims] == [
        "/claim/second-vulnerability"
    ]
    assert first_result.source_records[0].has_current_claims is True
    assert second_result.source_records[0].has_current_claims is True


@pytest.mark.parametrize(
    "kwargs, exception",
    [
        ({"vulnerability_id": 0}, ValueError),
        ({"extractor_code": " "}, ValueError),
        ({"extractor_version": ""}, ValueError),
    ],
)
def test_policy_rejects_invalid_arguments(inventory_engine, kwargs, exception):
    _, vulnerability_id, _ = _seed_vulnerability(inventory_engine)
    arguments = {
        "vulnerability_id": vulnerability_id,
        "extractor_code": EXTRACTOR,
        "extractor_version": VERSION,
    }
    arguments.update(kwargs)
    with inventory_engine.connect() as connection:
        with pytest.raises(exception):
            ClaimSelectionPolicy().select(connection, **arguments)


def test_no_correlated_source_records_is_complete_empty_selection(inventory_engine):
    _, vulnerability_id, _ = _seed_vulnerability(inventory_engine)
    result = _select(inventory_engine, vulnerability_id)
    assert result.source_records == ()
    assert result.selection_complete is True
    assert result.has_current_claims is False
    assert result.selected_claims == ()


def test_nonexistent_vulnerability_is_an_integrity_error(inventory_engine):
    from security_agent.assessment.claim_selection import ClaimSelectionIntegrityError

    with inventory_engine.connect() as connection:
        with connection.begin():
            with pytest.raises(ClaimSelectionIntegrityError, match="does not exist"):
                ClaimSelectionPolicy().select(
                    connection,
                    vulnerability_id=999999,
                    extractor_code=EXTRACTOR,
                    extractor_version=VERSION,
                )
