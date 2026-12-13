from hashlib import sha256
import json

from sqlalchemy import insert, select

from security_agent.assessment.assessment_aggregator import (
    AssessmentAggregationInput,
    AssessmentAggregator,
)
from security_agent.assessment.assessment_policy import (
    AssessmentPolicy,
    SourceExtractorRule,
)
from security_agent.assessment.claim_context_preparation import ClaimContextPreparer
from security_agent.assessment.claim_evaluation import (
    ClaimApplicabilityEvaluator,
    ClaimEvaluationInput,
    ClaimEvaluator,
    InventoryComponentData,
    InventoryComponentRef,
    InventoryPresence,
    InventoryVersionSource,
)
from security_agent.assessment.claim_version_scope import VersionInterpretationPolicy
from security_agent.assessment.condition_evaluation import ConditionEvaluator
from security_agent.assessment.nvd_condition_input import NvdConditionInputBuilder
from security_agent.assessment.product_evaluation import (
    ProductEvaluationStatus,
    ProductEvaluator,
)
from security_agent.assessment.product_evaluation_preparation import (
    ProductEvaluationPreparer,
)
from security_agent.assessment.product_matching import (
    ClaimAliasRule,
    InventoryAliasRule,
    InventoryProductIdentity,
    ProductMatcher,
)
from security_agent.assessment.revision_payload_loader import (
    SourceRecordRevisionPayloadLoader,
)
from security_agent.assessment.selection import (
    ClaimSelectionResult,
    SelectedClaim,
    SelectionReason,
    SelectionStatus,
    SourceRecordSelectionResult,
)
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole,
    ExtractorApplicability,
    SourceExtractorExpectation,
    build_selection_coverage,
)
from security_agent.assessment.status import AssessmentStatus
from security_agent.assessment.version_comparison import VersionComparatorRegistry
from security_agent.assessment.version_scope_compatibility import (
    VersionScopeCompatibilityRegistry,
)
from security_agent.collectors.nvd import NvdCollector
from security_agent.sources.models import (
    Source,
    SourceRecord,
    SourceRecordRevision,
    SourceRun,
)
from security_agent.vulnerability.models import Vulnerability
from security_agent.vulnerability.nvd_cpe import NvdCpeExtractor


NOW = "2026-02-03T04:05:06.123456Z"
POLICY_VERSION = "assessment-policy-test-v1"
PRODUCT_KEY = "https://example.invalid/products/widget"
VULNERABILITY_ID = 950
INVENTORY_SNAPSHOT_ID = 900


def _payload(version: str) -> dict[str, object]:
    return {
        "configurations": [
            {
                "operator": "OR",
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:acme:widget:{}:*:*:*:*:*:*:*".format(
                                    version
                                ),
                                "matchCriteriaId": "01234567-89ab-cdef-0123-456789abcdef",
                            }
                        ],
                    }
                ],
            }
        ]
    }


def test_prepares_product_evaluation_input_from_a_saved_nvd_revision(inventory_engine):
    latest_payload = _payload("2.0")
    with inventory_engine.begin() as connection:
        source_id = connection.execute(
            select(Source.id).where(Source.code == NvdCollector.source_code)
        ).scalar_one()
        vulnerability_id = connection.execute(
            insert(Vulnerability.__table__)
            .values(created_at=NOW, updated_at=NOW)
            .returning(Vulnerability.id)
        ).scalar_one()
        source_record_id = connection.execute(
            insert(SourceRecord.__table__)
            .values(
                source_id=source_id,
                external_record_id="CVE-2026-88888",
                created_at=NOW,
            )
            .returning(SourceRecord.id)
        ).scalar_one()
        source_run_id = connection.execute(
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
        latest_revision_id = connection.execute(
            insert(SourceRecordRevision.__table__)
            .values(
                source_record_id=source_record_id,
                source_run_id=source_run_id,
                source_id=source_id,
                revision_number=2,
                content_hash=sha256(b"nvd-product-evaluation").hexdigest(),
                hash_scheme="json-canonical-v1",
                payload_json=json.dumps(latest_payload),
                observed_at=NOW,
            )
            .returning(SourceRecordRevision.id)
        ).scalar_one()

    selected_extraction_id = 700
    component = InventoryComponentData(
        ref=InventoryComponentRef(90, "nginx", False, 900),
        presence=InventoryPresence.PRESENT,
        identity=InventoryProductIdentity(
            "nginx", package_name="nginx", installation_source="apt"
        ),
    )

    with inventory_engine.connect() as connection:
        with connection.begin():
            payload = SourceRecordRevisionPayloadLoader().load(
                connection,
                source_record_id=source_record_id,
                source_record_revision_id=latest_revision_id,
            )

    draft = NvdCpeExtractor().extract(payload).claims[0]
    selected = SelectedClaim(
        claim_id=800,
        vulnerability_id=vulnerability_id,
        source_record_id=source_record_id,
        source_record_revision_id=latest_revision_id,
        extraction_id=selected_extraction_id,
        claim=draft,
    )
    expectation = SourceExtractorExpectation(
        source_record_id=source_record_id,
        source_code="nvd",
        latest_revision_id=latest_revision_id,
        latest_revision_number=2,
        applicability=ExtractorApplicability.APPLICABLE,
        extractor_code="nvd-cpe",
        extractor_version="1",
        semantic_role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )
    selection_record = SourceRecordSelectionResult(
        source_record_id=source_record_id,
        latest_revision_id=latest_revision_id,
        latest_revision_number=2,
        selected_extraction_id=selected_extraction_id,
        selection_status=SelectionStatus.SELECTED,
        selection_reason=SelectionReason.EXTRACTION_SELECTED,
        selected_claims=(selected,),
        selection_complete=True,
        has_current_claims=True,
    )
    selection = ClaimSelectionResult(
        vulnerability_id=vulnerability_id,
        extractor_code="nvd-cpe",
        extractor_version="1",
        source_records=(selection_record,),
        selection_complete=True,
        has_current_claims=True,
    )
    coverage = build_selection_coverage(
        vulnerability_id=vulnerability_id,
        assessment_policy_version=POLICY_VERSION,
        expectations=(expectation,),
        selection_results=(selection,),
    )
    policy = AssessmentPolicy(
        POLICY_VERSION,
        (
            SourceExtractorRule(
                "nvd",
                "nvd-cpe",
                "1",
                ExtractorApplicability.APPLICABLE,
                ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
            ),
        ),
    )
    matcher = ProductMatcher(
        (
            InventoryAliasRule(
                "test-inventory-widget",
                PRODUCT_KEY,
                "nginx",
                package_name="nginx",
                installation_source="apt",
            ),
        ),
        (ClaimAliasRule("test-claim-widget", PRODUCT_KEY, "acme", "widget"),),
    )
    context_preparer = ClaimContextPreparer(
        applicability_evaluator=ClaimApplicabilityEvaluator(
            matcher, VersionComparatorRegistry()
        ),
        assessment_policy=policy,
        version_interpretation_policy=VersionInterpretationPolicy(POLICY_VERSION),
    )
    prepared = context_preparer.prepare(
        selection_coverage=coverage,
        components=(component,),
        version_sources={
            (selected.claim_id, component.ref): InventoryVersionSource.UPSTREAM
        },
    )

    condition_input = NvdConditionInputBuilder().build(
        payload,
        vulnerability_id=vulnerability_id,
        source_record_revision_id=latest_revision_id,
        coverage_entry=coverage.entries[0],
        component=component,
        prepared_contexts=prepared,
    )
    condition_result = ConditionEvaluator().evaluate(condition_input)
    condition_contexts = {
        item.claim_id: item for item in condition_result.claim_contexts
    }
    claim_results = tuple(
        ClaimEvaluator().evaluate(
            ClaimEvaluationInput(
                context.applicability,
                condition_contexts[context.selected_claim.claim_id],
                context.source_context,
            )
        )
        for context in prepared
    )

    inputs = ProductEvaluationPreparer().prepare(
        selection_coverage=coverage,
        assessment_policy_version=POLICY_VERSION,
        prepared_contexts=prepared,
        claim_results=claim_results,
    )

    assert len(inputs) == 1
    assert inputs[0].component == component.ref
    assert inputs[0].inventory_snapshot_id == 900
    assert inputs[0].selection_coverage is coverage
    assert inputs[0].assessment_policy_version == POLICY_VERSION
    assert [item.claim_id for item in inputs[0].claim_results] == [selected.claim_id]
    assert inputs[0].claim_results[0].applicability == prepared[0].applicability
    assert inputs[0].source_contexts[0].source_record_revision_id == latest_revision_id
    assert inputs[0].version_scopes[0].claim_id == selected.claim_id

    evaluated = ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(
        inputs[0]
    )

    assert evaluated.component == component.ref
    assert evaluated.vulnerability_id == vulnerability_id
    assert evaluated.assessment_policy_version == POLICY_VERSION
    assert [item.claim_id for item in evaluated.claim_dispositions] == [
        selected.claim_id
    ]
    assert evaluated.status is ProductEvaluationStatus.UNKNOWN


def test_empty_current_claims_aggregate_to_unknown_without_product_results():
    coverage = build_selection_coverage(
        vulnerability_id=VULNERABILITY_ID,
        assessment_policy_version=POLICY_VERSION,
        expectations=(),
        selection_results=(),
    )
    assert coverage.selected_claims == ()
    assert coverage.has_current_claims is False

    inputs = ProductEvaluationPreparer().prepare(
        selection_coverage=coverage,
        assessment_policy_version=POLICY_VERSION,
        prepared_contexts=(),
        claim_results=(),
    )

    assert inputs == ()

    result = AssessmentAggregator().aggregate(
        AssessmentAggregationInput(
            vulnerability_id=VULNERABILITY_ID,
            inventory_snapshot_id=INVENTORY_SNAPSHOT_ID,
            product_results=(),
            claim_selection_results=(),
            selection_coverage=coverage,
        )
    )

    assert result.status is AssessmentStatus.UNKNOWN
    assert result.reason_codes == ("no_current_claims",)
    assert result.product_results == ()
    assert result.selection_coverage is coverage
