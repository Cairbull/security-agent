from dataclasses import replace

import pytest

from security_agent.assessment.assessment_policy import (
    AssessmentPolicy,
    SourceExtractorRule,
)
from security_agent.assessment.claim_context_preparation import (
    ClaimContextPreparer,
    PreparedClaimComponentContext,
)
from security_agent.assessment.claim_evaluation import (
    ClaimApplicabilityEvaluator,
    ClaimEvaluationInput,
    ClaimEvaluator,
    ClaimEvaluationResult,
    InventoryComponentData,
    InventoryComponentRef,
    InventoryPresence,
    InventoryVersionSource,
)
from security_agent.assessment.claim_version_scope import (
    ScopeKind,
    VersionDomain,
    VersionInterpretationPolicy,
    VersionInterpretationRule,
)
from security_agent.assessment.condition_evaluation import (
    ClaimConditionContextResult,
    ConditionLeafResult,
    ConditionStructure,
    ConditionTruth,
    ExpressionCompleteness,
)
from security_agent.assessment.exceptions import (
    AssessmentInputValidationError,
    AssessmentIntegrityError,
)
from security_agent.assessment.product_evaluation import (
    ProductEvaluationInput,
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
    SelectionCoverage,
    SourceExtractorExpectation,
    build_selection_coverage,
)
from security_agent.assessment.version_comparison import (
    VersionComparatorRegistry,
    VersionComparisonOutcome,
    VersionComparisonResult,
    VersionValue,
)
from security_agent.assessment.version_scope_compatibility import (
    VersionScopeCompatibilityRegistry,
)
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)


POLICY_VERSION = "assessment-test-v1"
SOURCE_CODE = "test-feed"
EXTRACTOR_CODE = "test-extractor"
EXTRACTOR_VERSION = "1"
VULNERABILITY_ID = 10
PRODUCT_KEY = "https://example.invalid/products/test-product"
SNAPSHOT_ID = 900
VERSION_SCHEME = "numeric-test-v1"


class NumericComparator:
    scheme = VERSION_SCHEME

    def compare(self, left, right):
        first, second = int(left.value), int(right.value)
        outcome = (
            VersionComparisonOutcome.LESS
            if first < second
            else VersionComparisonOutcome.GREATER
            if first > second
            else VersionComparisonOutcome.EQUAL
        )
        return VersionComparisonResult(
            outcome, None, "Compared numeric fixture versions."
        )


def _draft(locator: str) -> AffectedProductClaimDraft:
    return AffectedProductClaimDraft(
        vendor="test-vendor",
        product="test-product",
        vulnerable=True,
        cpe_2_3=None,
        ecosystem=None,
        package_identifier=None,
        version_scheme=VERSION_SCHEME,
        version_expression=None,
        lower_version="1",
        lower_inclusive=True,
        upper_version="3",
        upper_inclusive=True,
        fixed_versions=None,
        parser_status=ClaimParserStatus.PARSED,
        source_locator=locator,
        configuration_context={"configuration_index": 0, "fixture": True},
    )


def _selected(claim_id: int, *, record_id: int = 20) -> SelectedClaim:
    return SelectedClaim(
        claim_id=claim_id,
        vulnerability_id=VULNERABILITY_ID,
        source_record_id=record_id,
        source_record_revision_id=record_id + 100,
        extraction_id=record_id + 200,
        claim=_draft("/claim/{}".format(claim_id)),
    )


def _policy() -> AssessmentPolicy:
    return AssessmentPolicy(
        POLICY_VERSION,
        (
            SourceExtractorRule(
                SOURCE_CODE,
                EXTRACTOR_CODE,
                EXTRACTOR_VERSION,
                ExtractorApplicability.APPLICABLE,
                ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
            ),
        ),
    )


def _expectation(record_id: int = 20) -> SourceExtractorExpectation:
    return SourceExtractorExpectation(
        source_record_id=record_id,
        source_code=SOURCE_CODE,
        latest_revision_id=record_id + 100,
        latest_revision_number=3,
        applicability=ExtractorApplicability.APPLICABLE,
        extractor_code=EXTRACTOR_CODE,
        extractor_version=EXTRACTOR_VERSION,
        semantic_role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )


def _record_result(
    record_id: int,
    *,
    claims: tuple[SelectedClaim, ...] = (),
    status: SelectionStatus | None = None,
) -> SourceRecordSelectionResult:
    if status is None:
        status = (
            SelectionStatus.SELECTED if claims else SelectionStatus.COMPLETED_EMPTY
        )
    missing = status is SelectionStatus.MISSING_EXTRACTION
    empty = status is SelectionStatus.COMPLETED_EMPTY
    return SourceRecordSelectionResult(
        source_record_id=record_id,
        latest_revision_id=record_id + 100,
        latest_revision_number=3,
        selected_extraction_id=None if missing else record_id + 200,
        selection_status=status,
        selection_reason=(
            SelectionReason.EXTRACTION_MISSING
            if missing
            else SelectionReason.EXTRACTION_COMPLETED_EMPTY
            if empty
            else SelectionReason.EXTRACTION_SELECTED
        ),
        selected_claims=() if missing else claims,
        selection_complete=not missing,
        has_current_claims=bool(claims) and not missing,
    )


def _coverage(
    claims: tuple[SelectedClaim, ...] = (),
    *,
    policy_version: str = POLICY_VERSION,
    incomplete: bool = False,
) -> SelectionCoverage:
    record_ids = sorted({claim.source_record_id for claim in claims}) or [20]
    expectations = [_expectation(record_id) for record_id in record_ids]
    records = [
        _record_result(
            record_id,
            claims=tuple(
                claim for claim in claims if claim.source_record_id == record_id
            ),
        )
        for record_id in record_ids
    ]
    if incomplete:
        expectations.append(_expectation(21))
        records.append(_record_result(21, status=SelectionStatus.MISSING_EXTRACTION))
    selection = ClaimSelectionResult(
        vulnerability_id=VULNERABILITY_ID,
        extractor_code=EXTRACTOR_CODE,
        extractor_version=EXTRACTOR_VERSION,
        source_records=tuple(records),
        selection_complete=all(record.selection_complete for record in records),
        has_current_claims=any(record.has_current_claims for record in records),
    )
    return build_selection_coverage(
        vulnerability_id=VULNERABILITY_ID,
        assessment_policy_version=policy_version,
        expectations=tuple(expectations),
        selection_results=(selection,),
    )


def _components() -> tuple[InventoryComponentData, ...]:
    nginx_identity = InventoryProductIdentity(
        "nginx", package_name="pkg", installation_source="apt"
    )
    return (
        InventoryComponentData(
            InventoryComponentRef(101, "nginx", False, SNAPSHOT_ID),
            InventoryPresence.PRESENT,
            nginx_identity,
            package_version=VersionValue("2", VERSION_SCHEME),
            upstream_version=VersionValue("2", VERSION_SCHEME),
        ),
        InventoryComponentData(
            InventoryComponentRef(102, "nginx", False, SNAPSHOT_ID),
            InventoryPresence.PRESENT,
            nginx_identity,
            package_version=VersionValue("5", VERSION_SCHEME),
            upstream_version=VersionValue("5", VERSION_SCHEME),
        ),
        InventoryComponentData(
            InventoryComponentRef(None, "nginx", True, SNAPSHOT_ID),
            InventoryPresence.MISSING,
            InventoryProductIdentity("nginx"),
        ),
        InventoryComponentData(
            InventoryComponentRef(103, "operating_system", False, SNAPSHOT_ID),
            InventoryPresence.PRESENT,
            InventoryProductIdentity("operating_system", distribution_name="Ubuntu"),
            distribution_version=VersionValue("2", VERSION_SCHEME),
        ),
    )


def _context_preparer() -> ClaimContextPreparer:
    matcher = ProductMatcher(
        inventory_rules=(
            InventoryAliasRule(
                "test-nginx",
                PRODUCT_KEY,
                "nginx",
                package_name="pkg",
                installation_source="apt",
            ),
            InventoryAliasRule(
                "test-os",
                PRODUCT_KEY,
                "operating_system",
                distribution_name="Ubuntu",
            ),
        ),
        claim_rules=(
            ClaimAliasRule(
                "test-claim", PRODUCT_KEY, "test-vendor", "test-product"
            ),
        ),
    )
    return ClaimContextPreparer(
        applicability_evaluator=ClaimApplicabilityEvaluator(
            matcher, _comparator_registry()
        ),
        assessment_policy=_policy(),
        version_interpretation_policy=VersionInterpretationPolicy(
            POLICY_VERSION,
            (
                VersionInterpretationRule(
                    interpretation_rule_id="test-range-rule",
                    source_code=SOURCE_CODE,
                    extractor_code=EXTRACTOR_CODE,
                    extractor_version=EXTRACTOR_VERSION,
                    kind=ScopeKind.RANGE,
                    domain=VersionDomain.PACKAGE,
                    version_scheme=VERSION_SCHEME,
                ),
            ),
        ),
    )


def _comparator_registry() -> VersionComparatorRegistry:
    registry = VersionComparatorRegistry()
    registry.register(NumericComparator())
    return registry


def _version_sources(claims, components):
    sources = {}
    for component in components:
        if component.ref.is_virtual:
            source = None
        elif component.ref.component_type == "operating_system":
            source = InventoryVersionSource.DISTRIBUTION
        else:
            source = InventoryVersionSource.PACKAGE
        for claim in claims:
            sources[(claim.claim_id, component.ref)] = source
    return sources


def _prepared(
    claims: tuple[SelectedClaim, ...],
    components: tuple[InventoryComponentData, ...],
    coverage: SelectionCoverage | None = None,
) -> tuple[PreparedClaimComponentContext, ...]:
    return _context_preparer().prepare(
        selection_coverage=coverage if coverage is not None else _coverage(claims),
        components=components,
        version_sources=_version_sources(claims, components),
    )


def _condition_context(applicability) -> ClaimConditionContextResult:
    selected = applicability.claim.selected_claim
    ref = applicability.component
    leaf = ConditionLeafResult(
        configuration_index=0,
        node_index=0,
        cpe_match_index=0,
        source_locator=applicability.source_locator,
        claim_id=applicability.claim_id,
        vulnerability_id=selected.vulnerability_id,
        source_record_id=selected.source_record_id,
        source_record_revision_id=selected.source_record_revision_id,
        extraction_id=selected.extraction_id,
        component_id=ref.component_id,
        component_type=ref.component_type,
        component_is_virtual=ref.is_virtual,
        truth=ConditionTruth.TRUE,
        mapping_reason="exact_source_locator",
    )
    return ClaimConditionContextResult(
        claim_id=applicability.claim_id,
        component_id=ref.component_id,
        component_type=ref.component_type,
        is_virtual=ref.is_virtual,
        vulnerability_id=selected.vulnerability_id,
        source_record_id=selected.source_record_id,
        source_record_revision_id=selected.source_record_revision_id,
        extraction_id=selected.extraction_id,
        configuration_index=0,
        leaf_result=leaf,
        leaf_truth=ConditionTruth.TRUE,
        configuration_truth=ConditionTruth.TRUE,
        claim_context_truth=ConditionTruth.TRUE,
        completeness=ExpressionCompleteness.COMPLETE,
        reason_code="fixture_context",
        explanation="Fixture logical context.",
        structure=ConditionStructure.SOURCE_TREE,
    )


def _evaluate(prepared) -> tuple[ClaimEvaluationResult, ...]:
    evaluator = ClaimEvaluator()
    return tuple(
        evaluator.evaluate(
            ClaimEvaluationInput(
                context.applicability,
                _condition_context(context.applicability),
                context.source_context,
            )
        )
        for context in prepared
    )


def _evaluate_pair(claim: SelectedClaim, component: InventoryComponentData):
    return _evaluate(_prepared((claim,), (component,)))[0]


def _prepare(
    *,
    coverage: SelectionCoverage,
    contexts,
    results,
    policy_version: str = POLICY_VERSION,
) -> tuple[ProductEvaluationInput, ...]:
    return ProductEvaluationPreparer().prepare(
        selection_coverage=coverage,
        assessment_policy_version=policy_version,
        prepared_contexts=contexts,
        claim_results=results,
    )


def _sort_key(ref: InventoryComponentRef) -> tuple[str, bool, int, int]:
    return (
        ref.component_type,
        ref.is_virtual,
        ref.inventory_snapshot_id,
        ref.component_id or 0,
    )


def test_prepares_one_input_per_component_in_deterministic_order():
    claims = (_selected(1), _selected(2))
    components = _components()
    coverage = _coverage(claims)
    prepared = _prepared(claims, components, coverage)
    results = _evaluate(prepared)

    inputs = _prepare(coverage=coverage, contexts=prepared, results=results)

    assert len(inputs) == len(components)
    assert [item.component for item in inputs] == sorted(
        (component.ref for component in components), key=_sort_key
    )
    for item in inputs:
        assert item.vulnerability_id == VULNERABILITY_ID
        assert item.inventory_snapshot_id == SNAPSHOT_ID
        assert item.component.inventory_snapshot_id == SNAPSHOT_ID
        assert [result.claim_id for result in item.claim_results] == [1, 2]
        assert [context.claim_id for context in item.source_contexts] == [1, 2]
        assert [scope.claim_id for scope in item.version_scopes] == [1, 2]
        assert item.selection_coverage is coverage
        assert item.assessment_policy_version == POLICY_VERSION

    reordered = _prepare(
        coverage=coverage,
        contexts=tuple(reversed(prepared)),
        results=tuple(reversed(results)),
    )
    assert reordered == inputs


def test_single_component_produces_one_input():
    claims = (_selected(1),)
    component = _components()[0]
    coverage = _coverage(claims)
    prepared = _prepared(claims, (component,), coverage)
    results = _evaluate(prepared)

    inputs = _prepare(coverage=coverage, contexts=prepared, results=results)

    assert len(inputs) == 1
    assert inputs[0].component == component.ref
    assert [result.claim_id for result in inputs[0].claim_results] == [1]


def test_virtual_component_keeps_virtual_identity_and_inventory_presence():
    claim = _selected(1)
    virtual = _components()[2]
    coverage = _coverage((claim,))
    prepared = _prepared((claim,), (virtual,), coverage)
    results = _evaluate(prepared)

    inputs = _prepare(coverage=coverage, contexts=prepared, results=results)

    assert len(inputs) == 1
    assert inputs[0].component.is_virtual is True
    assert inputs[0].component.component_id is None
    assert inputs[0].component == virtual.ref
    assert {result.inventory_presence for result in inputs[0].claim_results} == {
        InventoryPresence.MISSING
    }


def test_empty_current_claims_produce_no_inputs():
    for incomplete in (False, True):
        coverage = _coverage((), incomplete=incomplete)
        assert coverage.selected_claims == ()
        assert coverage.has_current_claims is False

        assert (
            _prepare(coverage=coverage, contexts=(), results=()) == ()
        )


def test_empty_current_claims_reject_unexpected_contexts_and_results():
    claim = _selected(1)
    component = _components()[0]
    prepared = _prepared((claim,), (component,))
    results = _evaluate(prepared)

    with pytest.raises(AssessmentIntegrityError, match="must be empty"):
        _prepare(
            coverage=_coverage(()),
            contexts=prepared,
            results=results,
        )


def test_non_empty_current_claims_with_empty_prepared_contexts_are_rejected():
    coverage = _coverage((_selected(1),))
    assert coverage.selected_claims != ()
    assert coverage.has_current_claims is True

    with pytest.raises(
        AssessmentInputValidationError,
        match="missing current selected Claims",
    ):
        _prepare(coverage=coverage, contexts=(), results=())


def test_incomplete_coverage_is_preserved_without_discarding_selected_claims():
    claim = _selected(1)
    component = _components()[0]
    coverage = _coverage((claim,), incomplete=True)
    assert coverage.coverage_complete is False
    assert coverage.significant_applicability_gap is True
    prepared = _prepared((claim,), (component,), coverage)
    results = _evaluate(prepared)

    inputs = _prepare(coverage=coverage, contexts=prepared, results=results)

    assert len(inputs) == 1
    assert inputs[0].selection_coverage is coverage
    assert [result.claim_id for result in inputs[0].claim_results] == [1]
    assert len(inputs[0].claim_results) == len(coverage.selected_claims)

    evaluated = ProductEvaluator(VersionScopeCompatibilityRegistry()).evaluate(
        inputs[0]
    )
    assert evaluated.status is ProductEvaluationStatus.UNKNOWN
    assert "significant_applicability_gap" in evaluated.reason_codes


def test_missing_result_is_rejected():
    claim = _selected(1)
    components = _components()[:2]
    coverage = _coverage((claim,))
    prepared = _prepared((claim,), components, coverage)
    results = _evaluate(prepared)[:-1]

    with pytest.raises(
        AssessmentInputValidationError, match="requires exactly one Claim result"
    ):
        _prepare(coverage=coverage, contexts=prepared, results=results)


def test_extra_result_is_rejected():
    claim = _selected(1)
    other = _selected(2)
    component = _components()[0]
    coverage = _coverage((claim,))
    prepared = _prepared((claim,), (component,), coverage)
    results = _evaluate(prepared) + (_evaluate_pair(other, component),)

    with pytest.raises(AssessmentInputValidationError, match="no prepared context"):
        _prepare(coverage=coverage, contexts=prepared, results=results)


def test_missing_prepared_context_is_rejected():
    claims = (_selected(1), _selected(2))
    component = _components()[0]
    coverage = _coverage(claims)
    prepared = _prepared(claims, (component,), coverage)
    results = _evaluate(prepared)
    contexts = tuple(
        context for context in prepared if context.selected_claim.claim_id == 1
    )

    with pytest.raises(
        AssessmentInputValidationError,
        match="no prepared context",
    ):
        _prepare(coverage=coverage, contexts=contexts, results=results)


def test_missing_result_for_one_claim_is_rejected():
    claims = (_selected(1), _selected(2))
    component = _components()[0]
    coverage = _coverage(claims)
    prepared = _prepared(claims, (component,), coverage)
    results = tuple(
        result for result in _evaluate(prepared) if result.claim_id == 1
    )

    with pytest.raises(
        AssessmentInputValidationError, match="no Claim evaluation result"
    ):
        _prepare(coverage=coverage, contexts=prepared, results=results)


def test_extra_prepared_context_is_rejected():
    claim = _selected(1)
    other = _selected(2)
    component = _components()[0]
    coverage = _coverage((claim,))
    prepared = _prepared((claim,), (component,), coverage)
    results = _evaluate(prepared)
    extra = _prepared((other,), (component,))

    with pytest.raises(
        AssessmentIntegrityError, match="not current selected Claims"
    ):
        _prepare(
            coverage=coverage,
            contexts=prepared + extra,
            results=results,
        )


@pytest.mark.parametrize("collection", ["contexts", "results"])
def test_duplicate_claim_component_pairs_are_rejected(collection):
    claim = _selected(1)
    component = _components()[0]
    coverage = _coverage((claim,))
    prepared = _prepared((claim,), (component,), coverage)
    results = _evaluate(prepared)

    contexts = prepared + prepared if collection == "contexts" else prepared
    claim_results = results + results if collection == "results" else results

    with pytest.raises(
        AssessmentInputValidationError, match="unique Claim/component pairs"
    ):
        _prepare(coverage=coverage, contexts=contexts, results=claim_results)


def test_cross_component_result_is_rejected():
    claim = _selected(1)
    first, second, _, third = _components()
    coverage = _coverage((claim,))
    prepared = _prepared((claim,), (first, second), coverage)
    results = (
        _evaluate_pair(claim, first),
        _evaluate_pair(claim, third),
    )

    with pytest.raises(
        AssessmentInputValidationError, match="requires exactly one Claim result"
    ):
        _prepare(coverage=coverage, contexts=prepared, results=results)


def test_result_from_another_snapshot_is_rejected():
    claim = _selected(1)
    component = _components()[0]
    coverage = _coverage((claim,))
    prepared = _prepared((claim,), (component,), coverage)
    results = _evaluate(prepared)
    other_snapshot = InventoryComponentRef(
        component.ref.component_id,
        component.ref.component_type,
        component.ref.is_virtual,
        SNAPSHOT_ID + 1,
    )
    redirected = tuple(
        replace(
            result,
            applicability=replace(result.applicability, component=other_snapshot),
        )
        for result in results
    )

    with pytest.raises(AssessmentIntegrityError, match="another Inventory Snapshot"):
        _prepare(coverage=coverage, contexts=prepared, results=redirected)


def test_contexts_from_multiple_snapshots_are_rejected():
    claim = _selected(1)
    component = _components()[0]
    coverage = _coverage((claim,))
    prepared = _prepared((claim,), (component,), coverage)
    results = _evaluate(prepared)
    other_snapshot_component = replace(
        component,
        ref=InventoryComponentRef(
            component.ref.component_id,
            component.ref.component_type,
            component.ref.is_virtual,
            SNAPSHOT_ID + 1,
        ),
    )
    other_context = replace(
        prepared[0],
        component=other_snapshot_component,
        applicability=replace(
            prepared[0].applicability,
            component=other_snapshot_component.ref,
        ),
    )

    with pytest.raises(
        AssessmentInputValidationError, match="same Inventory Snapshot"
    ):
        _prepare(
            coverage=coverage,
            contexts=prepared + (other_context,),
            results=results,
        )


def test_policy_version_mismatch_is_rejected():
    claim = _selected(1)
    component = _components()[0]
    coverage = _coverage((claim,))
    prepared = _prepared((claim,), (component,), coverage)
    results = _evaluate(prepared)

    with pytest.raises(
        AssessmentIntegrityError, match="does not match assessment_policy_version"
    ):
        _prepare(
            coverage=_coverage((claim,), policy_version="other-v1"),
            contexts=prepared,
            results=results,
        )


def test_empty_policy_version_is_rejected():
    claim = _selected(1)
    component = _components()[0]
    coverage = _coverage((claim,))

    with pytest.raises(
        AssessmentInputValidationError, match="assessment_policy_version"
    ):
        _prepare(
            coverage=coverage,
            contexts=_prepared((claim,), (component,), coverage),
            results=_evaluate(_prepared((claim,), (component,), coverage)),
            policy_version="",
        )


def test_result_provenance_must_match_prepared_context():
    claim = _selected(1)
    other_provenance = _selected(1, record_id=21)
    component = _components()[0]
    coverage = _coverage((claim,))
    prepared = _prepared((claim,), (component,), coverage)
    results = (_evaluate_pair(other_provenance, component),)

    with pytest.raises(AssessmentIntegrityError, match="provenance"):
        _prepare(coverage=coverage, contexts=prepared, results=results)


def test_context_must_retain_exact_selected_claim_value():
    claim = _selected(1)
    other_provenance = _selected(1, record_id=21)
    component = _components()[0]
    prepared = _prepared((claim,), (component,))
    results = _evaluate(prepared)

    with pytest.raises(
        AssessmentIntegrityError, match="exact selected Claim"
    ):
        _prepare(
            coverage=_coverage((other_provenance,)),
            contexts=prepared,
            results=results,
        )


def test_prepared_inputs_are_compatible_with_product_evaluator():
    claims = (_selected(1), _selected(2))
    components = _components()
    coverage = _coverage(claims)
    prepared = _prepared(claims, components, coverage)
    results = _evaluate(prepared)
    inputs = _prepare(coverage=coverage, contexts=prepared, results=results)
    evaluator = ProductEvaluator(VersionScopeCompatibilityRegistry())

    statuses = {}
    for item in inputs:
        evaluated = evaluator.evaluate(item)
        assert evaluated.component == item.component
        assert evaluated.vulnerability_id == VULNERABILITY_ID
        assert evaluated.selection_coverage is coverage
        assert evaluated.assessment_policy_version == POLICY_VERSION
        disposition_ids = {
            disposition.claim_id for disposition in evaluated.claim_dispositions
        }
        assert disposition_ids == {1, 2}
        statuses[item.component.component_id] = evaluated.status

    assert statuses[101] is ProductEvaluationStatus.AFFECTED
    assert statuses[102] is ProductEvaluationStatus.NOT_AFFECTED
    assert statuses[None] is ProductEvaluationStatus.UNKNOWN
    assert statuses[103] is ProductEvaluationStatus.AFFECTED
