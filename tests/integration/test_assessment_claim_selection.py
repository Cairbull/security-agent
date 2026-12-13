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


def _create_claim(
    connection,
    *,
    vulnerability_id,
    source_record_id,
    revision_id,
    extraction_id,
    locator,
    ecosystem=None,
    product="product",
):
    return connection.execute(
        insert(AffectedProductClaim.__table__)
        .values(
            vulnerability_id=vulnerability_id,
            source_record_id=source_record_id,
            source_record_revision_id=revision_id,
            extraction_id=extraction_id,
            vendor="vendor",
            product=product,
            vulnerable=True,
            ecosystem=ecosystem,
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


def _select(
    engine,
    vulnerability_id,
    *,
    extractor_code=EXTRACTOR,
    extractor_version=VERSION,
    ecosystem=None,
    product_names=None,
):
    with engine.connect() as connection:
        with connection.begin():
            return ClaimSelectionPolicy().select(
                connection,
                vulnerability_id=vulnerability_id,
                extractor_code=extractor_code,
                extractor_version=extractor_version,
                ecosystem=ecosystem,
                product_names=product_names,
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


def test_ecosystem_filter_selects_only_matching_release_claims(inventory_engine):
    """One extraction holds Claims for two Ubuntu releases of the same CVE."""
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-ecosystem-mixed",
            revisions=(1,),
        )
        extraction_id = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=2
        )
        target_claim_id = _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim/26.04",
            ecosystem="ubuntu:26.04",
        )
        other_claim_id = _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim/24.04",
            ecosystem="ubuntu:24.04",
        )

    # Omitted filter keeps the legacy behavior: every extraction Claim is selected.
    unfiltered = _select(inventory_engine, vulnerability_id)
    record = unfiltered.source_records[0]
    assert record.selection_status is SelectionStatus.SELECTED
    assert record.has_current_claims is True
    assert sorted(claim.claim_id for claim in record.selected_claims) == sorted(
        [target_claim_id, other_claim_id]
    )

    filtered = _select(inventory_engine, vulnerability_id, ecosystem="ubuntu:26.04")
    record = filtered.source_records[0]
    assert record.selection_status is SelectionStatus.SELECTED
    assert record.selection_reason.value == "extraction_selected_for_latest_revision"
    assert [claim.claim_id for claim in record.selected_claims] == [target_claim_id]
    assert record.selected_claims[0].claim.ecosystem == "ubuntu:26.04"
    assert filtered.selection_complete is True
    assert filtered.has_current_claims is True


def test_ecosystem_filter_isolates_correlated_source_records_per_release(inventory_engine):
    """Same CVE correlated to one source record per Ubuntu OVAL release file."""
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        target_record, target_revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="oval-file-26.04",
            revisions=(1, 2),
        )
        target_extraction = _create_extraction(
            connection,
            source_record_id=target_record,
            revision_id=target_revisions[2],
            claims_count=1,
        )
        target_claim_id = _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=target_record,
            revision_id=target_revisions[2],
            extraction_id=target_extraction,
            locator="/oval:26.04:def:1001",
            ecosystem="ubuntu:26.04",
        )
        other_record, other_revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="oval-file-24.04",
            revisions=(1,),
        )
        other_extraction = _create_extraction(
            connection,
            source_record_id=other_record,
            revision_id=other_revisions[1],
            claims_count=1,
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=other_record,
            revision_id=other_revisions[1],
            extraction_id=other_extraction,
            locator="/oval:24.04:def:1001",
            ecosystem="ubuntu:24.04",
        )

    filtered = _select(inventory_engine, vulnerability_id, ecosystem="ubuntu:26.04")
    # Every correlated source record is still reported, so downstream coverage
    # bookkeeping keeps a complete, gap-free entry per record.
    by_record = {item.source_record_id: item for item in filtered.source_records}
    assert set(by_record) == {target_record, other_record}

    target = by_record[target_record]
    assert target.selection_status is SelectionStatus.SELECTED
    assert target.selected_extraction_id == target_extraction
    assert [claim.claim_id for claim in target.selected_claims] == [target_claim_id]

    other = by_record[other_record]
    assert other.selection_status is SelectionStatus.COMPLETED_EMPTY
    assert (
        other.selection_reason.value
        == "extraction_completed_with_no_matching_ecosystem_claims"
    )
    assert other.selected_extraction_id == other_extraction
    assert other.selection_complete is True
    assert other.has_current_claims is False

    assert filtered.selection_complete is True
    assert filtered.has_current_claims is True
    assert [claim.claim_id for claim in filtered.selected_claims] == [target_claim_id]

    # Omitted filter: legacy behavior selects every release's Claims.
    unfiltered = _select(inventory_engine, vulnerability_id)
    assert {
        item.source_record_id: item.selection_status for item in unfiltered.source_records
    } == {
        target_record: SelectionStatus.SELECTED,
        other_record: SelectionStatus.SELECTED,
    }
    assert len(unfiltered.selected_claims) == 2


def test_ecosystem_filter_excludes_claims_without_ecosystem(inventory_engine):
    """NULL-ecosystem Claims are conservatively excluded while a filter is active."""
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-ecosystem-null",
            revisions=(1,),
        )
        extraction_id = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=2
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim/untagged",
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim/24.04",
            ecosystem="ubuntu:24.04",
        )

    filtered = _select(inventory_engine, vulnerability_id, ecosystem="ubuntu:26.04")
    record = filtered.source_records[0]
    assert record.selection_status is SelectionStatus.COMPLETED_EMPTY
    assert (
        record.selection_reason.value
        == "extraction_completed_with_no_matching_ecosystem_claims"
    )
    assert record.selected_claims == ()
    assert record.has_current_claims is False
    assert filtered.has_current_claims is False

    unfiltered = _select(inventory_engine, vulnerability_id)
    assert unfiltered.source_records[0].selection_status is SelectionStatus.SELECTED
    assert len(unfiltered.source_records[0].selected_claims) == 2


def test_ecosystem_filter_keeps_truly_empty_extraction_reason(inventory_engine):
    """A zero-claim extraction keeps the zero-claims reason even when filtering."""
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-ecosystem-empty",
            revisions=(1,),
        )
        _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=0
        )

    filtered = _select(inventory_engine, vulnerability_id, ecosystem="ubuntu:26.04")
    record = filtered.source_records[0]
    assert record.selection_status is SelectionStatus.COMPLETED_EMPTY
    assert record.selection_reason.value == "extraction_completed_with_zero_claims"
    assert record.selection_complete is True


def test_ecosystem_filter_still_enforces_extraction_integrity(inventory_engine):
    """The integrity check counts all stored Claims, not only filtered ones."""
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-ecosystem-mismatch",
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
            ecosystem="ubuntu:26.04",
        )

    with pytest.raises(ClaimSelectionIntegrityError, match="claims_count"):
        _select(inventory_engine, vulnerability_id, ecosystem="ubuntu:26.04")


def _seed_product_scope_case(inventory_engine, external_id, claims):
    """claims: tuple of (locator, product, ecosystem) for one extraction."""
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id=external_id,
            revisions=(1,),
        )
        extraction_id = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=len(claims)
        )
        claim_ids = {}
        for locator, product, ecosystem in claims:
            claim_ids[product] = _create_claim(
                connection,
                vulnerability_id=vulnerability_id,
                source_record_id=record_id,
                revision_id=revisions[1],
                extraction_id=extraction_id,
                locator=locator,
                ecosystem=ecosystem,
                product=product,
            )
    return vulnerability_id, claim_ids


def test_product_scope_selects_only_supported_packages(inventory_engine):
    """A1/A3: in-scope Claims are selected; unsupported products are excluded."""
    vulnerability_id, claim_ids = _seed_product_scope_case(
        inventory_engine,
        "selection-product-partial",
        (
            ("/claim/nginx", "nginx", "ubuntu:26.04"),
            ("/claim/openssl", "openssl", "ubuntu:26.04"),
            ("/claim/nginx-common", "nginx-common", "ubuntu:26.04"),
        ),
    )
    result = _select(inventory_engine, vulnerability_id, product_names=frozenset({"nginx"}))
    record = result.source_records[0]
    assert record.selection_status is SelectionStatus.SELECTED
    assert record.selection_reason.value == "extraction_selected_for_latest_revision"
    assert [claim.claim_id for claim in record.selected_claims] == [claim_ids["nginx"]]
    assert result.selection_complete is True
    assert result.has_current_claims is True


def test_product_scope_excluding_every_claim_is_complete_empty(inventory_engine):
    """A2: all Claims outside the scope report a complete empty selection."""
    vulnerability_id, _ = _seed_product_scope_case(
        inventory_engine,
        "selection-product-none",
        (
            ("/claim/openssl", "openssl", "ubuntu:26.04"),
            ("/claim/njs", "njs", None),
        ),
    )
    result = _select(inventory_engine, vulnerability_id, product_names=frozenset({"nginx"}))
    record = result.source_records[0]
    assert record.selection_status is SelectionStatus.COMPLETED_EMPTY
    assert record.selection_reason.value == "extraction_completed_with_no_matching_product_claims"
    assert record.selected_claims == ()
    assert record.selection_complete is True
    assert record.has_current_claims is False
    assert result.selection_complete is True
    assert result.has_current_claims is False


def test_product_scope_default_keeps_legacy_behavior(inventory_engine):
    """A4: product_names=None selects every extraction Claim (unchanged)."""
    vulnerability_id, claim_ids = _seed_product_scope_case(
        inventory_engine,
        "selection-product-legacy",
        (
            ("/claim/nginx", "nginx", "ubuntu:26.04"),
            ("/claim/openssl", "openssl", "ubuntu:26.04"),
        ),
    )
    result = _select(inventory_engine, vulnerability_id)
    record = result.source_records[0]
    assert record.selection_status is SelectionStatus.SELECTED
    assert sorted(claim.claim_id for claim in record.selected_claims) == sorted(claim_ids.values())


def test_product_scope_applies_after_ecosystem_filter(inventory_engine):
    """A5: the ecosystem filter decides first; product scope narrows the rest."""
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-product-ecosystem",
            revisions=(1,),
        )
        extraction_id = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=3
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim/24.04-nginx",
            ecosystem="ubuntu:24.04",
            product="nginx",
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim/26.04-nginx",
            ecosystem="ubuntu:26.04",
            product="nginx",
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim/26.04-openssl",
            ecosystem="ubuntu:26.04",
            product="openssl",
        )

    # Ecosystem excludes the other release; product scope then keeps nginx.
    result = _select(
        inventory_engine,
        vulnerability_id,
        ecosystem="ubuntu:26.04",
        product_names=frozenset({"nginx"}),
    )
    record = result.source_records[0]
    assert record.selection_status is SelectionStatus.SELECTED
    assert len(record.selected_claims) == 1
    assert record.selected_claims[0].claim.product == "nginx"
    assert record.selected_claims[0].claim.ecosystem == "ubuntu:26.04"

    # Ecosystem-empty extraction reports the ecosystem reason even when the
    # product scope would also exclude everything.
    all_other_release = _select(
        inventory_engine,
        vulnerability_id,
        ecosystem="ubuntu:22.04",
        product_names=frozenset({"nginx"}),
    )
    record = all_other_release.source_records[0]
    assert record.selection_status is SelectionStatus.COMPLETED_EMPTY
    assert (
        record.selection_reason.value
        == "extraction_completed_with_no_matching_ecosystem_claims"
    )


def test_product_scope_matches_case_insensitively(inventory_engine):
    """A7: product matching is casefold/strip-normalized on both sides."""
    source_id, vulnerability_id, identifier_id = _seed_vulnerability(inventory_engine)
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            source_id=source_id,
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="selection-product-case",
            revisions=(1,),
        )
        extraction_id = _create_extraction(
            connection, source_record_id=record_id, revision_id=revisions[1], claims_count=1
        )
        _create_claim(
            connection,
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            revision_id=revisions[1],
            extraction_id=extraction_id,
            locator="/claim/Nginx",
            ecosystem="ubuntu:26.04",
            product="Nginx",
        )
    result = _select(inventory_engine, vulnerability_id, product_names=frozenset({" NGINX "}))
    record = result.source_records[0]
    assert record.selection_status is SelectionStatus.SELECTED
    assert len(record.selected_claims) == 1


def test_product_scope_rejects_invalid_arguments(inventory_engine):
    """A6: empty/whitespace/non-text product scopes are configuration errors."""
    _, vulnerability_id, _ = _seed_vulnerability(inventory_engine)
    with inventory_engine.connect() as connection:
        with pytest.raises(ValueError, match="must not be empty"):
            ClaimSelectionPolicy().select(
                connection,
                vulnerability_id=vulnerability_id,
                extractor_code=EXTRACTOR,
                extractor_version=VERSION,
                product_names=frozenset(),
            )
        with pytest.raises(ValueError, match="non-empty text"):
            ClaimSelectionPolicy().select(
                connection,
                vulnerability_id=vulnerability_id,
                extractor_code=EXTRACTOR,
                extractor_version=VERSION,
                product_names=frozenset({"nginx", " "}),
            )
        with pytest.raises(ValueError, match="frozenset"):
            ClaimSelectionPolicy().select(
                connection,
                vulnerability_id=vulnerability_id,
                extractor_code=EXTRACTOR,
                extractor_version=VERSION,
                product_names=["nginx"],
            )


@pytest.mark.parametrize(
    "kwargs, exception",
    [
        ({"vulnerability_id": 0}, ValueError),
        ({"extractor_code": " "}, ValueError),
        ({"extractor_version": ""}, ValueError),
        ({"ecosystem": ""}, ValueError),
        ({"ecosystem": "   "}, ValueError),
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
