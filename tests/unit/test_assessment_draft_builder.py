"""Focused tests for the Ubuntu Assessment draft builder and negative guard."""

from collections.abc import Mapping
from datetime import datetime, timezone

import pytest

from security_agent.assessment.assessment_aggregator import (
    AssessmentAggregationInput,
    AssessmentAggregator,
)
from security_agent.assessment.assessment_draft_builder import (
    PRODUCT_SCOPE_NEGATIVE_REASON_CODE,
    UbuntuAssessmentRecordFacts,
    UbuntuAssessmentScope,
    build_ubuntu_assessment_draft,
)
from security_agent.assessment.claim_evaluation import (
    ApplicabilityTruth,
    ClaimApplicabilityResult,
    ClaimData,
    ClaimDecisionBasis,
    ClaimEvaluationResult,
    ClaimOutcome,
    ClaimVersionEvaluationResult,
    InventoryComponentRef,
    InventoryPresence,
    VersionScopeOutcome,
)
from security_agent.assessment.claim_selection import ClaimSelectionResult
from security_agent.assessment.claim_source_context import ClaimSourceContext
from security_agent.assessment.claim_version_scope import (
    ClaimVersionScope,
    ScopeKind,
    VersionDomain,
)
from security_agent.assessment.condition_evaluation import (
    ClaimConditionContextResult,
    ConditionLeafResult,
    ConditionStructure,
    ConditionTruth,
    ExpressionCompleteness,
)
from security_agent.assessment.product_evaluation import (
    ProductEvaluationInput,
    ProductEvaluator,
)
from security_agent.assessment.product_matching import (
    ProductMatchMethod,
    ProductMatchOutcome,
    ProductMatchReason,
    ProductMatchResult,
)
from security_agent.assessment.selection import (
    SelectedClaim,
    SelectionReason,
    SelectionStatus,
    SourceRecordSelectionResult,
)
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole,
    CoverageSignificance,
    ExtractorApplicability,
    ExtractorCoverageResult,
    SelectionCoverage,
    SelectionCoverageStatus,
    SourceExtractorExpectation,
)
from security_agent.assessment.status import AssessmentStatus
from security_agent.assessment.version_comparison import VersionValue
from security_agent.assessment.version_scope_compatibility import (
    VersionScopeCompatibilityRegistry,
)
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)

VULNERABILITY_ID = 1
SNAPSHOT_ID = 2
SOURCE_RECORD_ID = 10
REVISION_ID = 20
REVISION_NUMBER = 1
EXTRACTION_ID = 30
POLICY_VERSION = "policy"
UBUNTU_SOURCE = "ubuntu_oval_cve_resolute"
SCOPE = UbuntuAssessmentScope(
    ecosystem="ubuntu:26.04",
    product_names=frozenset({"nginx"}),
    ubuntu_source_code=UBUNTU_SOURCE,
)
EVALUATED_AT = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)


def _selected_claim(claim_id, product="nginx"):
    draft = AffectedProductClaimDraft(
        vendor="Canonical",
        product=product,
        vulnerable=True,
        cpe_2_3=None,
        ecosystem="ubuntu:26.04",
        package_identifier=None,
        version_scheme="dpkg",
        version_expression=None,
        lower_version=None,
        lower_inclusive=None,
        upper_version="1.2.4",
        upper_inclusive=False,
        fixed_versions=None,
        parser_status=ClaimParserStatus.PARSED,
        source_locator="/claims/{}".format(claim_id),
        configuration_context={},
    )
    return SelectedClaim(
        claim_id, VULNERABILITY_ID, SOURCE_RECORD_ID, REVISION_ID, EXTRACTION_ID, draft
    )


def _chain(outcome):
    """Build the real evaluation chain for one Claim with the given outcome."""
    selected = _selected_claim(101)
    ref = InventoryComponentRef(44, "nginx", False, SNAPSHOT_ID)
    truth = {
        ClaimOutcome.AFFECTED: ApplicabilityTruth.TRUE,
        ClaimOutcome.NOT_APPLICABLE: ApplicabilityTruth.FALSE,
        ClaimOutcome.UNKNOWN: ApplicabilityTruth.UNKNOWN,
        ClaimOutcome.NEEDS_REVIEW: ApplicabilityTruth.NEEDS_REVIEW,
        ClaimOutcome.NOT_AFFECTED: ApplicabilityTruth.FALSE,
    }[outcome]
    if truth is ApplicabilityTruth.TRUE:
        match = ProductMatchResult(
            ProductMatchOutcome.MATCH,
            ProductMatchMethod.EXPLICIT_ALIAS,
            ProductMatchReason.MATCH_EXPLICIT_ALIAS,
            "fixture match",
        )
        version = ClaimVersionEvaluationResult(
            VersionScopeOutcome.WITHIN_SCOPE, VersionValue("1.2.3", "dpkg"), None, (), "fixture", "fixture"
        )
    elif truth is ApplicabilityTruth.FALSE:
        match = ProductMatchResult(
            ProductMatchOutcome.MATCH,
            ProductMatchMethod.EXPLICIT_ALIAS,
            ProductMatchReason.MATCH_EXPLICIT_ALIAS,
            "fixture match",
        )
        version = ClaimVersionEvaluationResult(
            VersionScopeOutcome.OUTSIDE_SCOPE, VersionValue("9.9.9", "dpkg"), None, (), "fixture", "fixture"
        )
    else:
        match = None
        version = None
    applicability = ClaimApplicabilityResult(
        claim=ClaimData(selected),
        component=ref,
        source_record_id=SOURCE_RECORD_ID,
        source_record_revision_id=REVISION_ID,
        extraction_id=EXTRACTION_ID,
        source_locator=selected.claim.source_locator,
        product_match=match,
        version_evaluation=version,
        truth=truth,
        reason_code="fixture",
        explanation="fixture",
        inventory_presence=InventoryPresence.PRESENT,
    )
    leaf = ConditionLeafResult(
        0, 0, 0, selected.claim.source_locator, 101, VULNERABILITY_ID,
        SOURCE_RECORD_ID, REVISION_ID, EXTRACTION_ID, 44, "nginx", False,
        ConditionTruth.TRUE, "exact_source_locator",
    )
    context = ClaimConditionContextResult(
        claim_id=101,
        component_id=44,
        component_type="nginx",
        is_virtual=False,
        vulnerability_id=VULNERABILITY_ID,
        source_record_id=SOURCE_RECORD_ID,
        source_record_revision_id=REVISION_ID,
        extraction_id=EXTRACTION_ID,
        configuration_index=0,
        leaf_result=leaf,
        leaf_truth=ConditionTruth.TRUE,
        configuration_truth=ConditionTruth.TRUE,
        claim_context_truth=ConditionTruth.TRUE,
        completeness=ExpressionCompleteness.COMPLETE,
        reason_code="fixture",
        explanation="fixture",
        structure=ConditionStructure.SOURCE_TREE,
    )
    basis = {
        ClaimOutcome.AFFECTED: ClaimDecisionBasis.SOURCE_APPLICABILITY_ASSERTION,
        ClaimOutcome.NOT_APPLICABLE: ClaimDecisionBasis.CLAIM_NOT_APPLICABLE,
        ClaimOutcome.NOT_AFFECTED: ClaimDecisionBasis.CLAIM_NOT_APPLICABLE,
        ClaimOutcome.UNKNOWN: ClaimDecisionBasis.INSUFFICIENT_EVIDENCE,
        ClaimOutcome.NEEDS_REVIEW: ClaimDecisionBasis.INSUFFICIENT_EVIDENCE,
    }[outcome]
    result = ClaimEvaluationResult(
        claim_id=101,
        component_id=44,
        component_type="nginx",
        component_is_virtual=False,
        outcome=outcome,
        decision_basis=basis,
        inventory_presence=None,
        applicability=applicability,
        condition_context=context,
        reason_code="fixture",
        explanation="fixture",
    )
    source_context = ClaimSourceContext(
        selected_claim=selected,
        source_code=UBUNTU_SOURCE,
        revision_number=REVISION_NUMBER,
        extractor_code="ubuntu-oval-affected-products",
        extractor_version="1",
        semantic_role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )
    version_scope = ClaimVersionScope(
        claim_id=101,
        kind=ScopeKind.RANGE,
        domain=VersionDomain.PACKAGE,
        version_scheme="dpkg",
        point_version=None,
        lower_bound=None,
        upper_bound="1.2.4",
        lower_inclusive=None,
        upper_inclusive=False,
        source_code=UBUNTU_SOURCE,
        source_record_id=SOURCE_RECORD_ID,
        source_record_revision_id=REVISION_ID,
        extraction_id=EXTRACTION_ID,
        extractor_code="ubuntu-oval-affected-products",
        extractor_version="1",
        source_locator=selected.claim.source_locator,
        policy_version=POLICY_VERSION,
        interpretation_rule_id="ubuntu-oval-range-dpkg",
        reason_code="version_range_interpreted_by_policy",
        assertion_fields=("upper_version",),
    )
    expectation = SourceExtractorExpectation(
        source_record_id=SOURCE_RECORD_ID,
        source_code=UBUNTU_SOURCE,
        latest_revision_id=REVISION_ID,
        latest_revision_number=REVISION_NUMBER,
        applicability=ExtractorApplicability.APPLICABLE,
        extractor_code="ubuntu-oval-affected-products",
        extractor_version="1",
        semantic_role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )
    entry = ExtractorCoverageResult(
        expectation, SelectionCoverageStatus.SELECTED, EXTRACTION_ID, (selected,), True,
        CoverageSignificance.NONE,
    )
    coverage = SelectionCoverage(VULNERABILITY_ID, POLICY_VERSION, (entry,), True, True)
    selection_result = ClaimSelectionResult(
        vulnerability_id=VULNERABILITY_ID,
        extractor_code="ubuntu-oval-affected-products",
        extractor_version="1",
        source_records=(
            SourceRecordSelectionResult(
                source_record_id=SOURCE_RECORD_ID,
                latest_revision_id=REVISION_ID,
                latest_revision_number=REVISION_NUMBER,
                selected_extraction_id=EXTRACTION_ID,
                selection_status=SelectionStatus.SELECTED,
                selection_reason=SelectionReason.EXTRACTION_SELECTED,
                selected_claims=(selected,),
                selection_complete=True,
                has_current_claims=True,
            ),
        ),
        selection_complete=True,
        has_current_claims=True,
    )
    product_input = ProductEvaluationInput(
        vulnerability_id=VULNERABILITY_ID,
        inventory_snapshot_id=SNAPSHOT_ID,
        component=ref,
        claim_results=(result,),
        source_contexts=(source_context,),
        version_scopes=(version_scope,),
        selection_coverage=coverage,
        assessment_policy_version=POLICY_VERSION,
    )
    product_result = ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(product_input)
    aggregation = AssessmentAggregator().aggregate(
        AssessmentAggregationInput(
            vulnerability_id=VULNERABILITY_ID,
            inventory_snapshot_id=SNAPSHOT_ID,
            product_results=(product_result,),
            claim_selection_results=(selection_result,),
            selection_coverage=coverage,
        )
    )
    return aggregation, ref


def _facts(stored, selected_ids, *, source_code=UBUNTU_SOURCE, record_id=SOURCE_RECORD_ID):
    return UbuntuAssessmentRecordFacts(
        source_record_id=record_id,
        source_code=source_code,
        source_record_revision_id=REVISION_ID,
        vulnerability_source_record_id=40,
        selected_extraction_id=EXTRACTION_ID if selected_ids else None,
        stored_claims=stored,
        selected_claim_ids=tuple(selected_ids),
    )


def _build(aggregation, facts, *, component_ref=None, presence=InventoryPresence.PRESENT):
    return build_ubuntu_assessment_draft(
        aggregation=aggregation,
        component_ref=component_ref or InventoryComponentRef(44, "nginx", False, SNAPSHOT_ID),
        component_presence=presence,
        record_facts=facts,
        scope=SCOPE,
        policy_version=POLICY_VERSION,
        engine_version="test-engine",
        evaluated_at=EVALUATED_AT,
        supersedes_assessment_id=None,
    )


# ---------------------------------------------------------------------------
# D: negative guard matrix
# ---------------------------------------------------------------------------


def test_guard_downgrades_not_affected_when_ubuntu_claims_were_excluded():
    """D1: real NOT_AFFECTED aggregation + 12 exclusions -> unknown draft."""
    aggregation, ref = _chain(ClaimOutcome.NOT_APPLICABLE)
    assert aggregation.status is AssessmentStatus.NOT_AFFECTED
    facts = (_facts(stored=13, selected_ids=(101,)),)
    result = _build(aggregation, facts, component_ref=ref)
    assert result.guard_applied is True
    assert result.excluded_claims == 12
    assert result.final_status is AssessmentStatus.UNKNOWN
    assert result.draft.assessment.status == "unknown"
    assert result.draft.assessment.reason_code == PRODUCT_SCOPE_NEGATIVE_REASON_CODE
    trace = result.draft.assessment.decision_trace
    assert trace["guard"]["applied"] is True
    assert trace["guard"]["original_status"] == "not_affected"
    assert trace["guard"]["final_status"] == "unknown"
    assert trace["aggregation"]["status"] == "not_affected"


def test_not_affected_stands_when_no_claims_were_excluded():
    """D2 / F1 shape: single-Claim definition, zero exclusions."""
    aggregation, ref = _chain(ClaimOutcome.NOT_APPLICABLE)
    facts = (_facts(stored=1, selected_ids=(101,)),)
    result = _build(aggregation, facts, component_ref=ref)
    assert result.guard_applied is False
    assert result.excluded_claims == 0
    assert result.final_status is AssessmentStatus.NOT_AFFECTED
    assert result.draft.assessment.status == "not_affected"
    assert result.draft.assessment.reason_code == aggregation.reason_codes[0]


def test_affected_stands_despite_excluded_claims():
    """D3 / F3 shape: positive verdicts are never downgraded by the guard."""
    aggregation, ref = _chain(ClaimOutcome.AFFECTED)
    assert aggregation.status is AssessmentStatus.AFFECTED
    facts = (_facts(stored=13, selected_ids=(101,)),)
    result = _build(aggregation, facts, component_ref=ref)
    assert result.guard_applied is False
    assert result.final_status is AssessmentStatus.AFFECTED
    assert result.draft.assessment.status == "affected"
    assert result.draft.assessment.decision_trace["guard"]["applied"] is False
    assert result.draft.assessment.decision_trace["guard"]["excluded_claims"] == 12


def test_needs_review_and_unknown_pass_through_untouched():
    """D4: only NOT_AFFECTED is downgraded."""
    for outcome, expected in (
        (ClaimOutcome.NEEDS_REVIEW, AssessmentStatus.NEEDS_REVIEW),
        (ClaimOutcome.UNKNOWN, AssessmentStatus.UNKNOWN),
    ):
        aggregation, ref = _chain(outcome)
        facts = (_facts(stored=5, selected_ids=(101,)),)
        result = _build(aggregation, facts, component_ref=ref)
        assert result.final_status is expected
        assert result.draft.assessment.status == expected.value
        assert result.draft.assessment.decision_trace["guard"]["applied"] is False


def test_exclusion_count_uses_only_ubuntu_records():
    """D5 / confirmation 4: other sources' ecosystem exclusions count zero."""
    aggregation, ref = _chain(ClaimOutcome.NOT_APPLICABLE)
    facts = (
        _facts(stored=7, selected_ids=(), source_code="nvd", record_id=11),
        _facts(stored=4, selected_ids=(), source_code="nginx_security", record_id=12),
        _facts(stored=3, selected_ids=(), source_code="cisa_kev", record_id=13),
        _facts(stored=13, selected_ids=(101,), source_code=UBUNTU_SOURCE),
    )
    result = _build(aggregation, facts, component_ref=ref)
    assert result.excluded_claims == 12
    ubuntu_rows = [
        row for row in result.draft.assessment.decision_trace["scope"]["records"]
        if row["source_code"] == UBUNTU_SOURCE
    ]
    assert ubuntu_rows[0]["excluded_claims"] == 12
    other_rows = [
        row for row in result.draft.assessment.decision_trace["scope"]["records"]
        if row["source_code"] != UBUNTU_SOURCE
    ]
    assert all(row["excluded_claims"] == 0 for row in other_rows)


def test_exclusion_counts_sum_and_clamp():
    """D6: multiple Ubuntu records sum; counts clamp at zero; None stored -> 0."""
    aggregation, ref = _chain(ClaimOutcome.NOT_APPLICABLE)
    facts = (
        _facts(stored=13, selected_ids=(101,), record_id=10),
        _facts(stored=2, selected_ids=(102,), record_id=51),
        _facts(stored=1, selected_ids=(103,), record_id=52),   # clamped to 0
        _facts(stored=None, selected_ids=(), record_id=53),    # no extraction
    )
    result = _build(aggregation, facts, component_ref=ref)
    assert result.excluded_claims == 12 + 1 + 0 + 0


# ---------------------------------------------------------------------------
# E: draft validity and evidence mapping
# ---------------------------------------------------------------------------


def test_draft_is_valid_and_trace_is_frozen():
    """E1: unique input keys, evidence resolves, frozen trace, UTC timestamp."""
    aggregation, ref = _chain(ClaimOutcome.AFFECTED)
    facts = (_facts(stored=13, selected_ids=(101,)),)
    result = _build(aggregation, facts, component_ref=ref)
    draft = result.draft
    keys = [item.input_key for item in draft.inputs]
    assert len(keys) == len(set(keys))
    input_keys = set(keys)
    assert all(item.input_key in input_keys for item in draft.evidence)
    assert draft.assessment.evaluated_at == EVALUATED_AT
    assert draft.assessment.vulnerability_id == VULNERABILITY_ID
    assert draft.assessment.inventory_snapshot_id == SNAPSHOT_ID
    assert draft.assessment.policy_version == POLICY_VERSION
    assert draft.assessment.engine_version == "test-engine"
    trace = draft.assessment.decision_trace
    assert isinstance(trace, Mapping)
    # frozen: nested collections are tuples, mutation must fail
    assert isinstance(trace["scope"]["records"], tuple)
    with pytest.raises(AttributeError):
        trace["scope"]["records"].append("x")


def test_evidence_polarity_mapping():
    """E3: claim outcomes and component presence map to valid polarities."""
    aggregation, ref = _chain(ClaimOutcome.AFFECTED)
    result = _build(aggregation, (_facts(stored=1, selected_ids=(101,)),), component_ref=ref)
    by_key = {item.input_key: item for item in result.draft.evidence}
    assert by_key["claim:101"].evidence_type == "affected_product_claim"
    assert by_key["claim:101"].polarity == "supports_affected"
    assert by_key["component:44"].evidence_type == "inventory_state"
    assert by_key["component:44"].polarity == "neutral"

    absent = _build(
        aggregation,
        (_facts(stored=1, selected_ids=(101,)),),
        component_ref=ref,
        presence=InventoryPresence.ABSENT,
    )
    absent_by_key = {item.input_key: item for item in absent.draft.evidence}
    assert absent_by_key["component:44"].polarity == "supports_not_affected"

    not_applicable, ref2 = _chain(ClaimOutcome.NOT_APPLICABLE)
    neutral = _build(not_applicable, (_facts(stored=1, selected_ids=(101,)),), component_ref=ref2)
    neutral_by_key = {item.input_key: item for item in neutral.draft.evidence}
    assert neutral_by_key["claim:101"].polarity == "neutral"


def test_virtual_component_uses_slot_input():
    aggregation, _ = _chain(ClaimOutcome.UNKNOWN)
    virtual = InventoryComponentRef(None, "nginx", True, SNAPSHOT_ID)
    result = _build(
        aggregation,
        (_facts(stored=1, selected_ids=(101,)),),
        component_ref=virtual,
        presence=InventoryPresence.MISSING,
    )
    slots = [
        item for item in result.draft.inputs if item.input_type == "inventory_component_slot"
    ]
    assert len(slots) == 1
    assert slots[0].component_type == "nginx"
    assert dict(slots[0].descriptor_json) == {"presence": "missing"}


def test_builder_rejects_claims_without_record_fact_provenance():
    aggregation, ref = _chain(ClaimOutcome.AFFECTED)
    with pytest.raises(ValueError, match="no record-fact provenance"):
        _build(aggregation, (), component_ref=ref)


def test_builder_rejects_invalid_inputs():
    aggregation, ref = _chain(ClaimOutcome.AFFECTED)
    with pytest.raises(ValueError, match="timezone-aware"):
        build_ubuntu_assessment_draft(
            aggregation=aggregation,
            component_ref=ref,
            component_presence=InventoryPresence.PRESENT,
            record_facts=(),
            scope=SCOPE,
            policy_version=POLICY_VERSION,
            engine_version="test-engine",
            evaluated_at=datetime(2026, 12, 13, 12, 0, 0),
            supersedes_assessment_id=None,
        )
    with pytest.raises(ValueError, match="supersedes_assessment_id"):
        build_ubuntu_assessment_draft(
            aggregation=aggregation,
            component_ref=ref,
            component_presence=InventoryPresence.PRESENT,
            record_facts=(),
            scope=SCOPE,
            policy_version=POLICY_VERSION,
            engine_version="test-engine",
            evaluated_at=EVALUATED_AT,
            supersedes_assessment_id=0,
        )
    with pytest.raises(TypeError, match="AssessmentEvaluationResult"):
        build_ubuntu_assessment_draft(
            aggregation="not-aggregation",
            component_ref=ref,
            component_presence=InventoryPresence.PRESENT,
            record_facts=(),
            scope=SCOPE,
            policy_version=POLICY_VERSION,
            engine_version="test-engine",
            evaluated_at=EVALUATED_AT,
            supersedes_assessment_id=None,
        )
    with pytest.raises(ValueError, match="non-empty frozenset"):
        UbuntuAssessmentScope(
            ecosystem="ubuntu:26.04",
            product_names=frozenset(),
            ubuntu_source_code=UBUNTU_SOURCE,
        )
    with pytest.raises(ValueError, match="positive integer"):
        UbuntuAssessmentRecordFacts(
            source_record_id=0,
            source_code=UBUNTU_SOURCE,
            source_record_revision_id=REVISION_ID,
            vulnerability_source_record_id=40,
            selected_extraction_id=None,
            stored_claims=None,
            selected_claim_ids=(),
        )


# ---------------------------------------------------------------------------
# Scope alias metadata (selection alias trace keys)
# ---------------------------------------------------------------------------


def test_default_scope_reports_empty_alias_metadata():
    """D7: a scope without alias rules records the empty defaults in the trace."""
    aggregation, ref = _chain(ClaimOutcome.AFFECTED)
    result = _build(aggregation, (_facts(stored=1, selected_ids=(101,)),), component_ref=ref)
    scope_trace = result.draft.assessment.decision_trace["scope"]
    assert scope_trace["selection_alias_ruleset_version"] is None
    assert tuple(scope_trace["selection_alias_rule_ids"]) == ()


def test_scope_alias_metadata_is_recorded_in_trace():
    """D8: configured alias rule IDs and ruleset version survive into the trace."""
    aggregation, ref = _chain(ClaimOutcome.AFFECTED)
    scope = UbuntuAssessmentScope(
        ecosystem="ubuntu:26.04",
        product_names=frozenset({"nginx"}),
        ubuntu_source_code=UBUNTU_SOURCE,
        selection_alias_rule_ids=("nvd-f5-nginx-open-source",),
        selection_alias_ruleset_version="selection-aliases-nvd-v1",
    )
    result = build_ubuntu_assessment_draft(
        aggregation=aggregation,
        component_ref=InventoryComponentRef(44, "nginx", False, SNAPSHOT_ID),
        component_presence=InventoryPresence.PRESENT,
        record_facts=(_facts(stored=1, selected_ids=(101,)),),
        scope=scope,
        policy_version=POLICY_VERSION,
        engine_version="test-engine",
        evaluated_at=EVALUATED_AT,
        supersedes_assessment_id=None,
    )
    scope_trace = result.draft.assessment.decision_trace["scope"]
    assert scope_trace["selection_alias_ruleset_version"] == "selection-aliases-nvd-v1"
    assert tuple(scope_trace["selection_alias_rule_ids"]) == (
        "nvd-f5-nginx-open-source",
    )


def test_scope_rejects_invalid_alias_metadata():
    """D9: alias rule IDs and ruleset version are paired, typed, unique text."""
    with pytest.raises(ValueError, match="must be provided together"):
        UbuntuAssessmentScope(
            ecosystem="ubuntu:26.04",
            product_names=frozenset({"nginx"}),
            ubuntu_source_code=UBUNTU_SOURCE,
            selection_alias_rule_ids=("nvd-f5-nginx-open-source",),
        )
    with pytest.raises(ValueError, match="must be provided together"):
        UbuntuAssessmentScope(
            ecosystem="ubuntu:26.04",
            product_names=frozenset({"nginx"}),
            ubuntu_source_code=UBUNTU_SOURCE,
            selection_alias_ruleset_version="selection-aliases-nvd-v1",
        )
    with pytest.raises(ValueError, match="must be a tuple"):
        UbuntuAssessmentScope(
            ecosystem="ubuntu:26.04",
            product_names=frozenset({"nginx"}),
            ubuntu_source_code=UBUNTU_SOURCE,
            selection_alias_rule_ids=["nvd-f5-nginx-open-source"],
            selection_alias_ruleset_version="selection-aliases-nvd-v1",
        )
    with pytest.raises(ValueError, match="must be unique"):
        UbuntuAssessmentScope(
            ecosystem="ubuntu:26.04",
            product_names=frozenset({"nginx"}),
            ubuntu_source_code=UBUNTU_SOURCE,
            selection_alias_rule_ids=("dup", "dup"),
            selection_alias_ruleset_version="selection-aliases-nvd-v1",
        )
    with pytest.raises(ValueError, match="non-empty text"):
        UbuntuAssessmentScope(
            ecosystem="ubuntu:26.04",
            product_names=frozenset({"nginx"}),
            ubuntu_source_code=UBUNTU_SOURCE,
            selection_alias_rule_ids=(" ",),
            selection_alias_ruleset_version="selection-aliases-nvd-v1",
        )
    with pytest.raises(ValueError, match="non-empty text"):
        UbuntuAssessmentScope(
            ecosystem="ubuntu:26.04",
            product_names=frozenset({"nginx"}),
            ubuntu_source_code=UBUNTU_SOURCE,
            selection_alias_rule_ids=("nvd-f5-nginx-open-source",),
            selection_alias_ruleset_version=" ",
        )