import pytest

from security_agent.assessment.claim_evaluation import (
    ApplicabilityTruth, ClaimApplicabilityResult, ClaimDecisionBasis,
    ClaimEvaluationResult, ClaimOutcome, ClaimVersionEvaluationResult,
    InventoryComponentRef, InventoryPresence, VersionScopeOutcome,
)
from security_agent.assessment.claim_source_context import ClaimSourceContext
from security_agent.assessment.claim_version_scope import ClaimVersionScope, ScopeKind, VersionDomain
from security_agent.assessment.product_evaluation import (
    ProductEvaluationInput, ProductEvaluationStatus, ProductEvaluator,
)
from security_agent.assessment.product_matching import (
    ProductMatchMethod, ProductMatchOutcome, ProductMatchReason, ProductMatchResult,
)
from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole, CoverageSignificance, ExtractorApplicability,
    ExtractorCoverageResult, SelectionCoverage, SelectionCoverageStatus,
    SourceExtractorExpectation,
)
from security_agent.assessment.version_comparison import VersionValue
from security_agent.assessment.version_scope_compatibility import VersionScopeCompatibilityRegistry
from security_agent.assessment.version_scope_compatibility import VersionScopeCompatibility
from security_agent.assessment.condition_evaluation import (
    ClaimConditionContextResult, ConditionLeafResult, ConditionStructure, ConditionTruth, ExpressionCompleteness,
)
from security_agent.vulnerability.affected_product_drafts import AffectedProductClaimDraft, ClaimParserStatus
from security_agent.assessment.product_evaluation import _classify_pair


def _case(claim_id, outcome=ClaimOutcome.AFFECTED, *, match=ProductMatchOutcome.MATCH,
          source_id=10, role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION):
    draft = AffectedProductClaimDraft("vendor", "product", True, None, None, None, "test", None, None, None, None, None, None, ClaimParserStatus.PARSED, "/claims/{}".format(claim_id), {})
    revision_id, extraction_id = source_id + 10, source_id + 20
    selected = SelectedClaim(claim_id, 1, source_id, revision_id, extraction_id, draft)
    ref = InventoryComponentRef(44, "nginx", False, 1)
    match_reason = {ProductMatchOutcome.MATCH: ProductMatchReason.MATCH_EXPLICIT_ALIAS,
                    ProductMatchOutcome.NO_MATCH: ProductMatchReason.NO_MATCH_CONFIRMED_DISTINCT_PRODUCTS,
                    ProductMatchOutcome.AMBIGUOUS: ProductMatchReason.AMBIGUOUS_NO_MATCH_RULE}[match]
    match_result = ProductMatchResult(match, None if match is ProductMatchOutcome.AMBIGUOUS else ProductMatchMethod.EXPLICIT_ALIAS, match_reason, "fixture match")
    truth = {ClaimOutcome.AFFECTED: ApplicabilityTruth.TRUE, ClaimOutcome.NOT_APPLICABLE: ApplicabilityTruth.FALSE, ClaimOutcome.UNKNOWN: ApplicabilityTruth.UNKNOWN, ClaimOutcome.NEEDS_REVIEW: ApplicabilityTruth.NEEDS_REVIEW}[outcome]
    version = None if truth is ApplicabilityTruth.NEEDS_REVIEW else ClaimVersionEvaluationResult({ApplicabilityTruth.TRUE: VersionScopeOutcome.WITHIN_SCOPE, ApplicabilityTruth.FALSE: VersionScopeOutcome.OUTSIDE_SCOPE, ApplicabilityTruth.UNKNOWN: VersionScopeOutcome.UNKNOWN}[truth], VersionValue("1", "test"), None, (), "test", "fixture")
    applicability = ClaimApplicabilityResult(
        claim=__import__("security_agent.assessment.claim_evaluation", fromlist=["ClaimData"]).ClaimData(selected),
        component=ref, source_record_id=source_id, source_record_revision_id=revision_id, extraction_id=extraction_id,
        source_locator=draft.source_locator, product_match=match_result, version_evaluation=version,
        truth=truth, reason_code="fixture", explanation="fixture", inventory_presence=InventoryPresence.PRESENT,
    )
    leaf = ConditionLeafResult(0, 0, 0, draft.source_locator, claim_id, 1, source_id, revision_id, extraction_id, 44, "nginx", False, ConditionTruth.TRUE, "exact_source_locator")
    condition = ClaimConditionContextResult(claim_id, 44, "nginx", False, 1, source_id, revision_id, extraction_id, 0, leaf, ConditionTruth.TRUE, ConditionTruth.TRUE, ConditionTruth.TRUE, ExpressionCompleteness.COMPLETE, "fixture", "fixture", ConditionStructure.SOURCE_TREE)
    basis = {ClaimOutcome.AFFECTED: ClaimDecisionBasis.SOURCE_APPLICABILITY_ASSERTION, ClaimOutcome.NOT_APPLICABLE: ClaimDecisionBasis.CLAIM_NOT_APPLICABLE, ClaimOutcome.UNKNOWN: ClaimDecisionBasis.INSUFFICIENT_EVIDENCE, ClaimOutcome.NEEDS_REVIEW: ClaimDecisionBasis.INSUFFICIENT_EVIDENCE}[outcome]
    result = ClaimEvaluationResult(claim_id, 44, "nginx", False, outcome, basis, None, applicability, condition, "fixture", "fixture")
    expectation = SourceExtractorExpectation(source_id, "test_source", revision_id, 1, ExtractorApplicability.APPLICABLE, "extractor", "1", role)
    significance = CoverageSignificance.NONE
    entry = ExtractorCoverageResult(expectation, SelectionCoverageStatus.SELECTED, extraction_id, (selected,), True, significance)
    coverage = SelectionCoverage(1, "policy", (entry,), True, True)
    context = ClaimSourceContext(selected, "test_source", 1, "extractor", "1", role)
    scope = ClaimVersionScope(claim_id, ScopeKind.UNSPECIFIED, VersionDomain.UNKNOWN, None, None, None, None, None, None, "test_source", source_id, revision_id, extraction_id, "extractor", "1", draft.source_locator, "policy", None, "version_assertion_absent", ())
    return result, context, scope, coverage


def _input(cases):
    first = cases[0]
    from dataclasses import replace
    entries = tuple(replace(c[3].entries[0], selected_claims=(c[0].applicability.claim.selected_claim,)) for c in cases)
    coverage = SelectionCoverage(1, "policy", entries, all(e.selection_complete for e in entries), bool(entries))
    return ProductEvaluationInput(1, 1, first[0].applicability.component, tuple(c[0] for c in cases), tuple(c[1] for c in cases), tuple(c[2] for c in cases), coverage, "policy")


def test_single_confirmed_affected_claim_is_affected_and_input_order_is_stable():
    a, b = _case(101, source_id=10), _case(102, source_id=11)
    evaluator = ProductEvaluator(VersionScopeCompatibilityRegistry())
    forward = evaluator.evaluate(_input([a, b]))
    reverse = evaluator.evaluate(_input([b, a]))
    assert forward.status is ProductEvaluationStatus.AFFECTED
    assert forward.claim_dispositions == reverse.claim_dispositions
    assert forward.reason_codes == reverse.reason_codes
    assert forward.pairwise_interactions[0].configuration_relationship == "unknown"
    assert forward.pairwise_interactions[0].logical_relationship == "unknown"


def test_confirmed_different_product_is_not_a_negative_vote():
    result = _case(101, ClaimOutcome.NOT_APPLICABLE, match=ProductMatchOutcome.NO_MATCH)
    evaluated = ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(_input([result]))
    assert evaluated.claim_dispositions[0].relevance.value == "other_product"
    assert evaluated.status is ProductEvaluationStatus.UNKNOWN


def test_zero_current_claims_is_unknown_even_when_coverage_is_complete():
    from dataclasses import replace
    from security_agent.assessment.selection_coverage import CoverageSignificance
    result = _case(101)
    entry = replace(result[3].entries[0], selection_status=SelectionCoverageStatus.COMPLETED_EMPTY,
                    selected_extraction_id=30, selected_claims=(), selection_complete=True,
                    significance=CoverageSignificance.NONE)
    coverage = replace(result[3], entries=(entry,), coverage_complete=True, has_current_claims=False)
    data = ProductEvaluationInput(1, 1, result[0].applicability.component, (), (), (), coverage, "policy")
    assert ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data).status is ProductEvaluationStatus.UNKNOWN


@pytest.mark.parametrize("snapshot_id", [0, -1, True])
def test_product_evaluation_input_rejects_invalid_snapshot_ids(snapshot_id):
    from dataclasses import replace

    data = _input([_case(101)])
    with pytest.raises(ValueError, match="inventory_snapshot_id"):
        replace(data, inventory_snapshot_id=snapshot_id)


def test_product_evaluation_input_rejects_snapshot_mismatch_before_claim_evaluation():
    from dataclasses import replace

    data = _input([_case(101)])
    with pytest.raises(ValueError, match="does not match"):
        replace(data, inventory_snapshot_id=2)


def test_product_result_retains_exact_full_coverage_and_derives_summary():
    data = _input([_case(101)])
    original_entries = data.selection_coverage.entries

    result = ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data)

    assert result.component.inventory_snapshot_id == data.inventory_snapshot_id == 1
    assert result.selection_coverage is data.selection_coverage
    assert result.selection_coverage.entries == original_entries
    assert result.selection_coverage.entries[0].expectation.semantic_role is ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION
    assert result.selection_coverage.entries[0].expectation.applicability is ExtractorApplicability.APPLICABLE
    assert result.selection_coverage.entries[0].selection_status is SelectionCoverageStatus.SELECTED
    assert result.coverage_summary.coverage_complete is data.selection_coverage.coverage_complete
    assert result.coverage_summary.has_current_claims is data.selection_coverage.has_current_claims
    assert result.coverage_summary.significant_applicability_gap is data.selection_coverage.significant_applicability_gap
    assert result.coverage_summary.entry_count == len(data.selection_coverage.entries)


def test_product_evaluator_preserves_snapshot_id_for_virtual_component():
    from dataclasses import replace
    from security_agent.assessment.claim_evaluation import InventoryComponentRef

    case = _case(101)
    empty_entry = replace(
        case[3].entries[0],
        selection_status=SelectionCoverageStatus.COMPLETED_EMPTY,
        selected_claims=(),
    )
    coverage = SelectionCoverage(1, "policy", (empty_entry,), True, False)
    component = InventoryComponentRef(None, "nginx", True, 1)
    data = ProductEvaluationInput(1, 1, component, (), (), (), coverage, "policy")

    result = ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data)

    assert result.component == component
    assert result.component.is_virtual is True
    assert result.component.inventory_snapshot_id == 1


def test_affected_plus_material_unknown_is_unknown():
    data = _input([_case(101, source_id=10), _case(102, ClaimOutcome.UNKNOWN, source_id=11)])
    assert ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data).status is ProductEvaluationStatus.UNKNOWN


def test_contextual_evidence_does_not_cancel_an_applicability_assertion():
    data = _input([_case(101, source_id=10), _case(102, source_id=11, role=ClaimSemanticRole.CONTEXTUAL_EVIDENCE)])
    result = ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data)
    assert result.status is ProductEvaluationStatus.AFFECTED
    assert not result.claim_dispositions[1].contributes


def test_unsupported_applicability_assertion_prevents_affected_verdict():
    data = _input([_case(101, source_id=10), _case(102, ClaimOutcome.UNKNOWN, source_id=11, role=ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION)])
    assert ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data).status is ProductEvaluationStatus.UNKNOWN


def test_ambiguous_identity_is_not_discarded():
    data = _input([_case(101, ClaimOutcome.UNKNOWN, match=ProductMatchOutcome.AMBIGUOUS)])
    result = ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data)
    assert result.status is ProductEvaluationStatus.UNKNOWN
    assert result.claim_dispositions[0].relevance.value == "ambiguous"


def test_affected_plus_claim_needs_review_yields_needs_review():
    data = _input([_case(101, source_id=10), _case(102, ClaimOutcome.NEEDS_REVIEW, match=ProductMatchOutcome.AMBIGUOUS, source_id=11)])
    assert ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data).status is ProductEvaluationStatus.NEEDS_REVIEW


def test_missing_contextual_extraction_does_not_cancel_confirmed_affected():
    from dataclasses import replace
    case = _case(101, source_id=10)
    coverage = case[3]
    expectation = SourceExtractorExpectation(12, "context_source", 22, 1, ExtractorApplicability.APPLICABLE, "context-extractor", "1", ClaimSemanticRole.CONTEXTUAL_EVIDENCE)
    missing = ExtractorCoverageResult(expectation, SelectionCoverageStatus.MISSING_EXTRACTION, None, (), False, CoverageSignificance.CONTEXTUAL_GAP)
    coverage = replace(coverage, entries=coverage.entries + (missing,), coverage_complete=False)
    data = ProductEvaluationInput(1, 1, case[0].applicability.component, (case[0],), (case[1],), (case[2],), coverage, "policy")
    assert ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data).status is ProductEvaluationStatus.AFFECTED


def test_missing_applicability_extraction_is_a_significant_gap():
    from dataclasses import replace
    case = _case(101, source_id=10)
    coverage = case[3]
    expectation = SourceExtractorExpectation(12, "missing_source", 22, 1, ExtractorApplicability.APPLICABLE, "missing-extractor", "1", ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION)
    missing = ExtractorCoverageResult(expectation, SelectionCoverageStatus.MISSING_EXTRACTION, None, (), False, CoverageSignificance.SIGNIFICANT_APPLICABILITY_GAP)
    coverage = replace(coverage, entries=coverage.entries + (missing,), coverage_complete=False)
    data = ProductEvaluationInput(1, 1, case[0].applicability.component, (case[0],), (case[1],), (case[2],), coverage, "policy")
    assert ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data).status is ProductEvaluationStatus.UNKNOWN


def test_not_applicable_is_not_a_negative_vote_beside_affected():
    data = _input([_case(101, source_id=10), _case(102, ClaimOutcome.NOT_APPLICABLE, source_id=11)])
    result = ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data)
    assert result.status is ProductEvaluationStatus.AFFECTED
    assert not result.claim_dispositions[1].contributes


def test_all_current_claims_not_applicable_with_full_coverage_is_not_affected():
    data = _input([_case(101, ClaimOutcome.NOT_APPLICABLE)])
    assert ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data).status is ProductEvaluationStatus.NOT_AFFECTED


def test_provenance_and_policy_mismatches_are_contract_errors():
    from dataclasses import replace
    case = _case(101)
    wrong_scope = replace(case[2], extraction_id=999)
    with pytest.raises(ValueError, match="provenance"):
        ProductEvaluationInput(1, 1, case[0].applicability.component, (case[0],), (case[1],), (wrong_scope,), case[3], "policy")
    wrong_policy = replace(case[2], policy_version="other")
    with pytest.raises(ValueError, match="policy"):
        ProductEvaluationInput(1, 1, case[0].applicability.component, (case[0],), (case[1],), (wrong_policy,), case[3], "policy")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source_code", "other-source"),
        ("revision_number", 99),
        ("extractor_code", "other-extractor"),
        ("extractor_version", "99"),
    ],
)
def test_source_context_provenance_must_match_exact_coverage_expectation(field, value):
    from dataclasses import replace
    case = _case(101)
    invalid_context = replace(case[1], **{field: value})
    with pytest.raises(ValueError, match="exact SelectionCoverage expectation"):
        ProductEvaluationInput(1, 1, case[0].applicability.component, (case[0],),
            (invalid_context,), (case[2],), case[3], "policy")


def test_version_scope_locator_must_match_selected_claim():
    from dataclasses import replace
    case = _case(101)
    invalid_scope = replace(case[2], source_locator="/different/locator")
    with pytest.raises(ValueError, match="source_locator"):
        ProductEvaluationInput(1, 1, case[0].applicability.component, (case[0],),
            (case[1],), (invalid_scope,), case[3], "policy")


def _inventory_state_case(case, presence):
    from dataclasses import replace
    app = case[0].applicability
    absent = presence is InventoryPresence.ABSENT
    applicability = replace(app, product_match=None, version_evaluation=None,
        truth=ApplicabilityTruth.FALSE if absent else ApplicabilityTruth.UNKNOWN,
        reason_code="component_explicitly_absent" if absent else "component_presence_unknown",
        explanation="fixture Inventory state", inventory_presence=presence)
    outcome = ClaimOutcome.NOT_AFFECTED if absent else ClaimOutcome.UNKNOWN
    basis = ClaimDecisionBasis.INVENTORY_STATE
    result = replace(case[0], outcome=outcome, decision_basis=basis,
        inventory_presence=presence, applicability=applicability,
        reason_code="fixture_inventory_state")
    return (result, case[1], case[2], case[3])


@pytest.mark.parametrize("presence", [InventoryPresence.UNKNOWN, InventoryPresence.MISSING])
def test_unknown_or_missing_inventory_state_never_becomes_not_affected(presence):
    case = _inventory_state_case(_case(101), presence)
    assert ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(_input([case])).status is ProductEvaluationStatus.UNKNOWN


def test_explicit_inventory_absence_is_not_affected():
    case = _inventory_state_case(_case(101), InventoryPresence.ABSENT)
    result = ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(_input([case]))
    assert result.status is ProductEvaluationStatus.NOT_AFFECTED
    assert result.claim_dispositions[0].decision_basis is ClaimDecisionBasis.INVENTORY_STATE


def test_conflicting_inventory_states_for_one_component_are_rejected():
    a = _inventory_state_case(_case(101, source_id=10), InventoryPresence.ABSENT)
    b = _case(102, source_id=11)
    with pytest.raises(ValueError, match="same Inventory presence"):
        _input([a, b])


def test_inapplicable_source_does_not_create_a_coverage_gap():
    from dataclasses import replace
    case = _case(101, ClaimOutcome.NOT_APPLICABLE)
    data = _input([case])
    expectation = SourceExtractorExpectation(12, "inactive_source", 22, 1,
        ExtractorApplicability.INAPPLICABLE, "inactive-extractor", "1", ClaimSemanticRole.CONTEXTUAL_EVIDENCE)
    entry = ExtractorCoverageResult(expectation, SelectionCoverageStatus.INAPPLICABLE,
        None, (), True, CoverageSignificance.NONE)
    coverage = replace(data.selection_coverage, entries=data.selection_coverage.entries + (entry,))
    data = replace(data, selection_coverage=coverage)
    assert ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(data).status is ProductEvaluationStatus.NOT_AFFECTED


def test_duplicate_claim_ids_are_rejected():
    a, b = _case(101, source_id=10), _case(101, source_id=11)
    with pytest.raises(ValueError, match="unique"):
        _input([a, b])


def test_every_current_coverage_claim_must_have_an_evaluation_result():
    case = _case(101)
    with pytest.raises(ValueError, match="every current selected Claim"):
        ProductEvaluationInput(1, 1, case[0].applicability.component, (), (), (), case[3], "policy")


def test_pair_guard_preserves_disjoint_opposition_without_invalid_public_dtos():
    classification, reason = _classify_pair(
        opposing=True,
        identities_confirmed=True,
        compatibility=VersionScopeCompatibility.DISJOINT,
        conditions_confirmed=False,
    )
    assert classification == "unresolved_disjoint_opposition"
    assert reason == "opposite_results_disjoint_scopes"


def test_overlapping_scopes_require_confirmed_condition_relationship_for_review():
    unknown, _ = _classify_pair(opposing=True, identities_confirmed=True,
        compatibility=VersionScopeCompatibility.OVERLAP, conditions_confirmed=False)
    review, _ = _classify_pair(opposing=True, identities_confirmed=True,
        compatibility=VersionScopeCompatibility.OVERLAP, conditions_confirmed=True)
    assert unknown == "unresolved_conditions"
    assert review == "review_conflict"

