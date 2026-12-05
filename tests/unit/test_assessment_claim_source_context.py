from dataclasses import FrozenInstanceError

import pytest

from security_agent.assessment.claim_source_context import ClaimSourceContext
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
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)


def _claim(claim_id, *, source_id=20, revision_id=30, extraction_id=50, vendor="vendor", product="product", context=None):
    draft = AffectedProductClaimDraft(
        vendor=vendor,
        product=product,
        vulnerable=None,
        cpe_2_3="cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*" if context is not None else None,
        ecosystem=None,
        package_identifier=None,
        version_scheme="cpe-2.3" if context is not None else None,
        version_expression=None,
        lower_version=None,
        lower_inclusive=None,
        upper_version=None,
        upper_inclusive=None,
        fixed_versions=None,
        parser_status=ClaimParserStatus.UNSUPPORTED,
        source_locator="/claim/{}".format(claim_id),
        configuration_context=context or {"source": "nginx_security", "assertion_field": "vulnerable"},
    )
    return SelectedClaim(claim_id, 10, source_id, revision_id, extraction_id, draft)


def _context(claim, source_code, extractor_code, role, revision_number=2):
    expectation = SourceExtractorExpectation(
        source_record_id=claim.source_record_id,
        source_code=source_code,
        latest_revision_id=claim.source_record_revision_id,
        latest_revision_number=revision_number,
        applicability=ExtractorApplicability.APPLICABLE,
        extractor_code=extractor_code,
        extractor_version="1",
        semantic_role=role,
    )
    record = SourceRecordSelectionResult(
        source_record_id=claim.source_record_id,
        latest_revision_id=claim.source_record_revision_id,
        latest_revision_number=revision_number,
        selected_extraction_id=claim.extraction_id,
        selection_status=SelectionStatus.SELECTED,
        selection_reason=SelectionReason.EXTRACTION_SELECTED,
        selected_claims=(claim,),
        selection_complete=True,
        has_current_claims=True,
    )
    selection = ClaimSelectionResult(10, extractor_code, "1", (record,), True, True)
    coverage = build_selection_coverage(
        vulnerability_id=10,
        assessment_policy_version="assessment-policy-v1",
        expectations=(expectation,),
        selection_results=(selection,),
    )
    return ClaimSourceContext.from_coverage(claim, coverage.entries[0])


@pytest.mark.parametrize(
    "source,extractor,role,claim_context,expected_significance",
    [
        ("nvd", "nvd-cpe", ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION,
         {"configuration_index": 1, "node_index": 0}, True),
        ("nginx_security", "nginx-products", ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION,
         {"source": "nginx_security", "assertion_field": "vulnerable"}, True),
        ("cisa_kev", "cisa-kev", ClaimSemanticRole.CONTEXTUAL_EVIDENCE,
         {"source": "cisa_kev"}, False),
    ],
)
def test_source_context_preserves_role_identity_and_claim_provenance(
    source, extractor, role, claim_context, expected_significance
):
    claim = _claim(1, context=claim_context)
    context = _context(claim, source, extractor, role)
    assert context.selected_claim == claim
    assert context.claim_id == claim.claim_id
    assert context.vulnerability_id == claim.vulnerability_id
    assert context.source_record_revision_id == claim.source_record_revision_id
    assert context.extraction_id == claim.extraction_id
    assert context.revision_number == 2
    assert context.semantic_role is role
    assert context.product_identity[:2] == ("vendor", "product")
    assert context.potentially_significant is expected_significance
    assert context.can_establish_applicability is (
        role is ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION
    )
    with pytest.raises(FrozenInstanceError):
        context.source_code = "other"


def test_claim_context_rejects_claim_outside_selected_coverage_entry():
    claim = _claim(1)
    other = _claim(2, extraction_id=51)
    context_for_claim = _context(claim, "nvd", "nvd-cpe", ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION)
    assert context_for_claim.claim_id == 1
    with pytest.raises(ValueError, match="does not match"):
        ClaimSourceContext.from_coverage(other, _coverage_entry(claim))


def _coverage_entry(claim):
    expectation = SourceExtractorExpectation(
        source_record_id=20,
        source_code="nvd",
        latest_revision_id=30,
        latest_revision_number=2,
        applicability=ExtractorApplicability.APPLICABLE,
        extractor_code="nvd-cpe",
        extractor_version="1",
        semantic_role=ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION,
    )
    record = SourceRecordSelectionResult(
        20, 30, 2, 50, SelectionStatus.SELECTED, SelectionReason.EXTRACTION_SELECTED,
        (claim,), True, True,
    )
    selection = ClaimSelectionResult(10, "nvd-cpe", "1", (record,), True, True)
    return build_selection_coverage(
        vulnerability_id=10,
        assessment_policy_version="assessment-policy-v1",
        expectations=(expectation,),
        selection_results=(selection,),
    ).entries[0]


def test_source_role_is_not_inferred_from_configuration_context():
    claim = _claim(1, context={"source": "cisa_kev"})
    context = _context(claim, "nvd", "nvd-cpe", ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION)
    assert context.source_code == "nvd"
    assert context.semantic_role is ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION

