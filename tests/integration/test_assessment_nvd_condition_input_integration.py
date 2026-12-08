from hashlib import sha256
import json

from sqlalchemy import insert, select

from security_agent.assessment.assessment_policy import (
    AssessmentPolicy,
    SourceExtractorRule,
)
from security_agent.assessment.claim_context_preparation import (
    ClaimContextPreparer,
)
from security_agent.assessment.claim_evaluation import (
    ClaimApplicabilityEvaluator,
    InventoryComponentData,
    InventoryComponentRef,
    InventoryPresence,
    InventoryVersionSource,
)
from security_agent.assessment.claim_version_scope import VersionInterpretationPolicy
from security_agent.assessment.condition_evaluation import ConditionEvaluator
from security_agent.assessment.nvd_condition_input import NvdConditionInputBuilder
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
from security_agent.assessment.version_comparison import VersionComparatorRegistry
from security_agent.collectors.nvd import NvdCollector
from security_agent.sources.models import Source, SourceRecord, SourceRecordRevision, SourceRun
from security_agent.vulnerability.models import Vulnerability
from security_agent.vulnerability.nvd_cpe import NvdCpeExtractor


NOW = "2026-02-03T04:05:06.123456Z"
POLICY_VERSION = "assessment-policy-test-v1"
PRODUCT_KEY = "https://example.invalid/products/widget"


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


def test_builder_uses_payload_loaded_from_the_exact_latest_revision(inventory_engine):
    old_payload = _payload("1.0")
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
                external_record_id="CVE-2026-99999",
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
                records_received=2,
                records_processed=2,
                records_created=2,
                records_updated=0,
            )
            .returning(SourceRun.id)
        ).scalar_one()
        revision_ids = []
        for revision_number, payload in ((1, old_payload), (2, latest_payload)):
            revision_ids.append(
                connection.execute(
                    insert(SourceRecordRevision.__table__)
                    .values(
                        source_record_id=source_record_id,
                        source_run_id=source_run_id,
                        source_id=source_id,
                        revision_number=revision_number,
                        content_hash=sha256(
                            "payload-{}".format(revision_number).encode()
                        ).hexdigest(),
                        hash_scheme="json-canonical-v1",
                        payload_json=json.dumps(payload),
                        observed_at=NOW,
                    )
                    .returning(SourceRecordRevision.id)
                ).scalar_one()
            )

    latest_revision_id = revision_ids[1]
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
    assert draft.version_expression == "2.0"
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
    preparer = ClaimContextPreparer(
        applicability_evaluator=ClaimApplicabilityEvaluator(
            matcher, VersionComparatorRegistry()
        ),
        assessment_policy=policy,
        version_interpretation_policy=VersionInterpretationPolicy(POLICY_VERSION),
    )
    prepared = preparer.prepare(
        selection_coverage=coverage,
        components=(component,),
        version_sources={(selected.claim_id, component.ref): InventoryVersionSource.UPSTREAM},
    )

    condition_input = NvdConditionInputBuilder().build(
        payload,
        vulnerability_id=vulnerability_id,
        source_record_revision_id=latest_revision_id,
        coverage_entry=coverage.entries[0],
        component=component,
        prepared_contexts=prepared,
    )
    result = ConditionEvaluator().evaluate(condition_input)

    assert result.leaves[0].source_locator == "/configurations/0/nodes/0/cpeMatch/0"
    assert result.leaves[0].source_record_revision_id == latest_revision_id
    assert selected.claim.version_expression == "2.0"
