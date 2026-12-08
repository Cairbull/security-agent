from hashlib import sha256

import pytest
from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError

from security_agent.assessment.claim_selection import ClaimSelectionPolicy
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole,
    ExtractorApplicability,
    SelectionCoverageStatus,
    build_selection_coverage,
)
from security_agent.assessment.selection import SelectionStatus
from security_agent.sources.models import (
    Source,
    SourceRecord,
    SourceRecordRevision,
    SourceRun,
)
from security_agent.vulnerability.models import (
    AffectedProductExtraction,
    Vulnerability,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)


NOW = "2026-12-08T00:00:00.000000Z"


def _future_api():
    from security_agent.assessment.assessment_policy import (
        AssessmentPolicy,
        SourceExtractorRule,
    )
    from security_agent.assessment.assessment_policy_materializer import (
        AssessmentPolicyMaterializer,
    )

    return AssessmentPolicy, SourceExtractorRule, AssessmentPolicyMaterializer


def _seed_vulnerability(connection):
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
            value="CVE-2099-00001",
            created_at=NOW,
        )
        .returning(VulnerabilityIdentifier.id)
    ).scalar_one()
    return vulnerability_id, identifier_id


def _seed_source_record(
    connection,
    *,
    source_code,
    vulnerability_id,
    identifier_id,
    external_id,
    revision_numbers=(1,),
    enabled=True,
):
    source_id = connection.execute(
        select(Source.id).where(Source.code == source_code)
    ).scalar_one_or_none()
    if source_id is None:
        source_id = connection.execute(
            insert(Source.__table__)
            .values(
                code=source_code,
                name=source_code,
                source_type="vendor_advisory",
                provider="Test provider",
                reference_url=None,
                enabled=enabled,
                created_at=NOW,
                updated_at=NOW,
            )
            .returning(Source.id)
        ).scalar_one()
    else:
        connection.execute(
            Source.__table__.update()
            .where(Source.id == source_id)
            .values(enabled=enabled)
        )

    source_record_id = connection.execute(
        insert(SourceRecord.__table__)
        .values(
            source_id=source_id,
            external_record_id=external_id,
            created_at=NOW,
        )
        .returning(SourceRecord.id)
    ).scalar_one()
    run_id = connection.execute(
        insert(SourceRun.__table__)
        .values(
            source_id=source_id,
            started_at=NOW,
            finished_at=NOW,
            status="succeeded",
            records_received=1,
            records_processed=1,
            records_created=1,
            records_updated=0,
        )
        .returning(SourceRun.id)
    ).scalar_one()

    revision_ids = {}
    for number in revision_numbers:
        digest = sha256(f"{external_id}:{number}".encode()).hexdigest()
        revision_ids[number] = connection.execute(
            insert(SourceRecordRevision.__table__)
            .values(
                source_record_id=source_record_id,
                source_run_id=run_id,
                source_id=source_id,
                revision_number=number,
                content_hash=digest,
                hash_scheme="json-canonical-v1",
                payload_json="{}",
                observed_at=NOW,
            )
            .returning(SourceRecordRevision.id)
        ).scalar_one()

    connection.execute(
        insert(VulnerabilitySourceRecord.__table__).values(
            vulnerability_id=vulnerability_id,
            source_record_id=source_record_id,
            source_record_revision_id=revision_ids[revision_numbers[0]],
            vulnerability_identifier_id=identifier_id,
            created_at=NOW,
        )
    )
    return source_record_id, revision_ids


def _add_extraction(connection, *, source_record_id, revision_id, code, version):
    return connection.execute(
        insert(AffectedProductExtraction.__table__)
        .values(
            source_record_id=source_record_id,
            source_record_revision_id=revision_id,
            extractor_code=code,
            extractor_version=version,
            status="completed",
            claims_count=0,
            completed_at=NOW,
            created_at=NOW,
        )
        .returning(AffectedProductExtraction.id)
    ).scalar_one()


def _policy(api, rules=()):
    AssessmentPolicy, _, _ = api
    return AssessmentPolicy(policy_version="test-policy-v1", rules=tuple(rules))


def _rule(api, *, source="test-feed", code="test-extractor", version="1", applicability=None, role=None):
    _, SourceExtractorRule, _ = api
    return SourceExtractorRule(
        source_code=source,
        extractor_code=code,
        extractor_version=version,
        applicability=applicability or ExtractorApplicability.APPLICABLE,
        semantic_role=role or ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )


def _materialize(connection, api, vulnerability_id, policy):
    _, _, Materializer = api
    return Materializer().materialize(
        connection,
        vulnerability_id=vulnerability_id,
        policy=policy,
    )


def test_materializer_marks_known_source_without_policy_rule_unresolved(inventory_engine):
    api = _future_api()
    with inventory_engine.begin() as connection:
        vulnerability_id, identifier_id = _seed_vulnerability(connection)
        source_record_id, revisions = _seed_source_record(
            connection,
            source_code="test-feed",
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="unmapped-1",
            revision_numbers=(1,),
        )
        expectations = _materialize(
            connection,
            api,
            vulnerability_id,
            _policy(api, (_rule(api, source="another-test-feed"),)),
        )

    assert len(expectations) == 1
    expectation = expectations[0]
    assert expectation.source_record_id == source_record_id
    assert expectation.latest_revision_id == revisions[1]
    assert expectation.latest_revision_number == 1
    assert expectation.applicability is ExtractorApplicability.UNRESOLVED
    assert expectation.extractor_code is None
    assert expectation.extractor_version is None
    assert expectation.semantic_role is None


def test_materializer_creates_expectation_for_each_exact_rule_and_latest_revision(inventory_engine):
    api = _future_api()
    with inventory_engine.begin() as connection:
        vulnerability_id, identifier_id = _seed_vulnerability(connection)
        first_id, first_revisions = _seed_source_record(
            connection,
            source_code="test-feed",
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="multiple-1",
            revision_numbers=(2, 1),
        )
        second_id, second_revisions = _seed_source_record(
            connection,
            source_code="test-feed",
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="multiple-2",
            revision_numbers=(1, 4),
        )
        expectations = _materialize(
            connection,
            api,
            vulnerability_id,
            _policy(
                api,
                (
                    _rule(api, code="extractor-a", version="1"),
                    _rule(api, code="extractor-b", version="2"),
                ),
            ),
        )

    assert len(expectations) == 4
    by_key = {
        (item.source_record_id, item.extractor_code, item.extractor_version): item
        for item in expectations
    }
    assert by_key[(first_id, "extractor-a", "1")].latest_revision_id == first_revisions[2]
    assert by_key[(first_id, "extractor-a", "1")].latest_revision_number == 2
    assert by_key[(first_id, "extractor-b", "2")].latest_revision_id == first_revisions[2]
    assert by_key[(second_id, "extractor-a", "1")].latest_revision_id == second_revisions[4]
    assert by_key[(second_id, "extractor-b", "2")].latest_revision_number == 4
    assert all(item.applicability is ExtractorApplicability.APPLICABLE for item in expectations)


def test_materializer_does_not_filter_source_records_by_source_enabled(inventory_engine):
    api = _future_api()
    with inventory_engine.begin() as connection:
        vulnerability_id, identifier_id = _seed_vulnerability(connection)
        source_record_id, revisions = _seed_source_record(
            connection,
            source_code="disabled-test-feed",
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="disabled-source-1",
            revision_numbers=(1,),
            enabled=False,
        )
        expectations = _materialize(
            connection,
            api,
            vulnerability_id,
            _policy(api, (_rule(api, source="disabled-test-feed"),)),
        )

    assert len(expectations) == 1
    assert expectations[0].source_record_id == source_record_id
    assert expectations[0].latest_revision_id == revisions[1]
    assert expectations[0].applicability is ExtractorApplicability.APPLICABLE


def test_unknown_extractor_version_is_not_adopted_from_saved_extraction(inventory_engine):
    api = _future_api()
    with inventory_engine.begin() as connection:
        vulnerability_id, identifier_id = _seed_vulnerability(connection)
        source_record_id, revisions = _seed_source_record(
            connection,
            source_code="test-feed",
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="unknown-version-1",
            revision_numbers=(1,),
        )
        _add_extraction(
            connection,
            source_record_id=source_record_id,
            revision_id=revisions[1],
            code="test-extractor",
            version="2",
        )
        policy = _policy(api, (_rule(api, version="1"),))
        expectations = _materialize(connection, api, vulnerability_id, policy)
        selection = ClaimSelectionPolicy().select(
            connection,
            vulnerability_id=vulnerability_id,
            extractor_code="test-extractor",
            extractor_version="1",
        )
        coverage = build_selection_coverage(
            vulnerability_id=vulnerability_id,
            assessment_policy_version=policy.policy_version,
            expectations=expectations,
            selection_results=(selection,),
        )

    assert len(expectations) == 1
    assert expectations[0].extractor_version == "1"
    assert coverage.entries[0].selection_status is SelectionCoverageStatus.MISSING_EXTRACTION
    assert coverage.coverage_complete is False


def test_missing_and_completed_empty_extractions_remain_distinct(inventory_engine):
    api = _future_api()
    with inventory_engine.begin() as connection:
        vulnerability_id, identifier_id = _seed_vulnerability(connection)
        source_record_id, revisions = _seed_source_record(
            connection,
            source_code="test-feed",
            vulnerability_id=vulnerability_id,
            identifier_id=identifier_id,
            external_id="empty-vs-missing-1",
            revision_numbers=(1,),
        )
        policy = _policy(api, (_rule(api),))
        expectations = _materialize(connection, api, vulnerability_id, policy)
        missing_selection = ClaimSelectionPolicy().select(
            connection,
            vulnerability_id=vulnerability_id,
            extractor_code="test-extractor",
            extractor_version="1",
        )
        _add_extraction(
            connection,
            source_record_id=source_record_id,
            revision_id=revisions[1],
            code="test-extractor",
            version="1",
        )
        empty_selection = ClaimSelectionPolicy().select(
            connection,
            vulnerability_id=vulnerability_id,
            extractor_code="test-extractor",
            extractor_version="1",
        )
        missing_coverage = build_selection_coverage(
            vulnerability_id=vulnerability_id,
            assessment_policy_version=policy.policy_version,
            expectations=expectations,
            selection_results=(missing_selection,),
        )
        empty_coverage = build_selection_coverage(
            vulnerability_id=vulnerability_id,
            assessment_policy_version=policy.policy_version,
            expectations=expectations,
            selection_results=(empty_selection,),
        )

    assert missing_coverage.entries[0].selection_status is SelectionCoverageStatus.MISSING_EXTRACTION
    assert missing_coverage.coverage_complete is False
    assert empty_coverage.entries[0].selection_status is SelectionCoverageStatus.COMPLETED_EMPTY
    assert empty_coverage.coverage_complete is True
    assert empty_coverage.has_current_claims is False


def test_vulnerability_source_record_rejects_null_revision_id(inventory_engine):
    with inventory_engine.begin() as connection:
        vulnerability_id, identifier_id = _seed_vulnerability(connection)
        source_id = connection.execute(
            select(Source.id).where(Source.code == "nvd")
        ).scalar_one()
        source_record_id = connection.execute(
            insert(SourceRecord.__table__)
            .values(
                source_id=source_id,
                external_record_id="record-without-revision",
                created_at=NOW,
            )
            .returning(SourceRecord.id)
        ).scalar_one()

        with pytest.raises(IntegrityError):
            connection.execute(
                insert(VulnerabilitySourceRecord.__table__).values(
                    vulnerability_id=vulnerability_id,
                    source_record_id=source_record_id,
                    source_record_revision_id=None,
                    vulnerability_identifier_id=identifier_id,
                    created_at=NOW,
                )
            )


def test_vulnerability_without_source_records_produces_empty_incomplete_coverage(inventory_engine):
    api = _future_api()
    with inventory_engine.begin() as connection:
        vulnerability_id, _ = _seed_vulnerability(connection)
        policy = _policy(api, (_rule(api),))
        expectations = _materialize(connection, api, vulnerability_id, policy)
        coverage = build_selection_coverage(
            vulnerability_id=vulnerability_id,
            assessment_policy_version=policy.policy_version,
            expectations=expectations,
            selection_results=(),
        )

    assert expectations == ()
    assert coverage.entries == ()
    assert coverage.coverage_complete is False
    assert coverage.has_current_claims is False
