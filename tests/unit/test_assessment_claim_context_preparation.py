from dataclasses import FrozenInstanceError

import pytest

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
from security_agent.assessment.claim_version_scope import (
    ScopeKind,
    VersionInterpretationPolicy,
)
from security_agent.assessment.exceptions import (
    AssessmentInputValidationError,
    AssessmentIntegrityError,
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
    SelectionCoverageStatus,
    SourceExtractorExpectation,
    build_selection_coverage,
)
from security_agent.assessment.version_comparison import (
    VersionComparatorRegistry,
    VersionValue,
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


def _draft(locator: str) -> AffectedProductClaimDraft:
    return AffectedProductClaimDraft(
        vendor="test-vendor",
        product="test-product",
        vulnerable=True,
        cpe_2_3=None,
        ecosystem=None,
        package_identifier=None,
        version_scheme=None,
        version_expression=None,
        lower_version=None,
        lower_inclusive=None,
        upper_version=None,
        upper_inclusive=None,
        fixed_versions=None,
        parser_status=ClaimParserStatus.PARSED,
        source_locator=locator,
        configuration_context={"fixture": True},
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
        status = SelectionStatus.SELECTED if claims else SelectionStatus.COMPLETED_EMPTY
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
    claims: tuple[SelectedClaim, ...] = (), *, incomplete: bool = False
) -> SelectionCoverage:
    expectations = (_expectation(20),)
    records = [_record_result(20, claims=claims)]
    if incomplete:
        expectations += (_expectation(21),)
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
        assessment_policy_version=POLICY_VERSION,
        expectations=expectations,
        selection_results=(selection,),
    )


def _components() -> tuple[InventoryComponentData, ...]:
    return (
        InventoryComponentData(
            InventoryComponentRef(101, "operating_system", False, 900),
            InventoryPresence.PRESENT,
            InventoryProductIdentity("operating_system", distribution_name="Ubuntu"),
            distribution_version=VersionValue("22.04", "fixture-scheme"),
        ),
        InventoryComponentData(
            InventoryComponentRef(102, "nginx", False, 900),
            InventoryPresence.PRESENT,
            InventoryProductIdentity(
                "nginx", package_name="nginx", installation_source="apt"
            ),
            package_version=None,
            upstream_version=VersionValue("1.25", "fixture-scheme"),
        ),
        InventoryComponentData(
            InventoryComponentRef(103, "nginx", False, 900),
            InventoryPresence.PRESENT,
            InventoryProductIdentity(
                "nginx", package_name="nginx", installation_source="apt"
            ),
            package_version=VersionValue("1.24", "fixture-scheme"),
            upstream_version=VersionValue("1.25", "fixture-scheme"),
        ),
        InventoryComponentData(
            InventoryComponentRef(104, "nginx", False, 900),
            InventoryPresence.PRESENT,
            InventoryProductIdentity(
                "nginx", package_name="nginx", installation_source="apt"
            ),
            package_version=VersionValue("1.24", "fixture-scheme"),
            upstream_version=VersionValue("1.25", "fixture-scheme"),
        ),
    )


def _preparer() -> ClaimContextPreparer:
    matcher = ProductMatcher(
        inventory_rules=(
            InventoryAliasRule(
                "test-os", PRODUCT_KEY, "operating_system", distribution_name="Ubuntu"
            ),
            InventoryAliasRule(
                "test-nginx", PRODUCT_KEY, "nginx", package_name="nginx",
                installation_source="apt",
            ),
        ),
        claim_rules=(
            ClaimAliasRule("test-claim", PRODUCT_KEY, "test-vendor", "test-product"),
        ),
    )
    evaluator = ClaimApplicabilityEvaluator(matcher, VersionComparatorRegistry())
    return ClaimContextPreparer(
        applicability_evaluator=evaluator,
        assessment_policy=_policy(),
        version_interpretation_policy=VersionInterpretationPolicy(POLICY_VERSION),
    )


def _version_sources(claims, components):
    sources = {
        components[0].ref: InventoryVersionSource.DISTRIBUTION,
        components[1].ref: InventoryVersionSource.PACKAGE,
        components[2].ref: InventoryVersionSource.UPSTREAM,
        components[3].ref: None,
    }
    return {
        (claim.claim_id, component.ref): sources[component.ref]
        for claim in claims
        for component in components
    }


def test_prepares_every_claim_component_pair_with_explicit_version_source():
    claims = (_selected(1), _selected(2))
    components = _components()
    coverage = _coverage(claims)

    prepared = _preparer().prepare(
        selection_coverage=coverage,
        components=components,
        version_sources=_version_sources(claims, components),
    )

    assert len(prepared) == len(claims) * len(components)
    assert {(item.selected_claim.claim_id, item.component.ref) for item in prepared} == {
        (claim.claim_id, component.ref)
        for claim in claims
        for component in components
    }
    by_pair = {
        (item.selected_claim.claim_id, item.component.ref): item for item in prepared
    }
    expected = (
        (components[0], InventoryVersionSource.DISTRIBUTION, "22.04"),
        (components[1], InventoryVersionSource.PACKAGE, None),
        (components[2], InventoryVersionSource.UPSTREAM, "1.25"),
        (components[3], None, None),
    )
    for claim in claims:
        for component, version_source, version_value in expected:
            result = by_pair[(claim.claim_id, component.ref)]
            assert result.selected_claim == claim
            assert result.component == component
            assert result.applicability.claim.selected_claim == claim
            assert result.applicability.component == component.ref
            assert result.source_context.selected_claim == claim
            assert result.source_context.source_record_id == claim.source_record_id
            assert result.source_context.revision_number == 3
            assert result.version_scope.claim_id == claim.claim_id
            assert (
                result.version_scope.source_record_revision_id
                == claim.source_record_revision_id
            )
            assert result.version_scope.extraction_id == claim.extraction_id
            assert result.version_scope.source_locator == claim.claim.source_locator
            assert result.applicability.version_evaluation.version_source is version_source
            actual_version = result.applicability.version_evaluation.inventory_version
            assert (actual_version.value if actual_version else None) == version_value

    # PACKAGE explicitly selects an empty package version; the available upstream
    # value is not used as a fallback. The Claim carries no version assertion, so
    # the UNSPECIFIED scope reason takes precedence over the missing Inventory
    # version (scope-first evaluation).
    package_result = by_pair[(claims[0].claim_id, components[1].ref)]
    assert package_result.applicability.reason_code == "version_assertion_absent"
    with pytest.raises(FrozenInstanceError):
        prepared[0].selected_claim = claims[-1]


class _CapturingApplicabilityEvaluator(ClaimApplicabilityEvaluator):
    """Test double that records the exact inputs the preparer hands over."""

    def __init__(self, product_matcher, version_comparators):
        super().__init__(product_matcher, version_comparators)
        self.captured_inputs = []

    def evaluate(self, data):
        self.captured_inputs.append(data)
        return super().evaluate(data)


def test_prepares_pass_the_exact_built_scope_to_the_applicability_evaluator():
    claim = _selected(1)
    component = _components()[0]
    coverage = _coverage((claim,))
    matcher = ProductMatcher(
        inventory_rules=(
            InventoryAliasRule(
                "test-os", PRODUCT_KEY, "operating_system", distribution_name="Ubuntu"
            ),
            InventoryAliasRule(
                "test-nginx", PRODUCT_KEY, "nginx", package_name="nginx",
                installation_source="apt",
            ),
        ),
        claim_rules=(ClaimAliasRule("test-claim", PRODUCT_KEY, "test-vendor", "test-product"),),
    )
    evaluator = _CapturingApplicabilityEvaluator(matcher, VersionComparatorRegistry())
    preparer = ClaimContextPreparer(
        applicability_evaluator=evaluator,
        assessment_policy=_policy(),
        version_interpretation_policy=VersionInterpretationPolicy(POLICY_VERSION),
    )
    prepared = preparer.prepare(
        selection_coverage=coverage,
        components=(component,),
        version_sources={(claim.claim_id, component.ref): InventoryVersionSource.DISTRIBUTION},
    )

    assert len(evaluator.captured_inputs) == 1
    captured = evaluator.captured_inputs[0]
    # The evaluator receives the exact scope object the preparer built and stored
    # on the prepared context: not a rebuild and not a reinterpretation.
    assert captured.version_scope is prepared[0].version_scope
    assert captured.version_scope.kind is ScopeKind.UNSPECIFIED


@pytest.mark.parametrize("mutation", ["missing", "extra"])
def test_version_sources_must_exactly_cover_the_cartesian_product(mutation):
    claims = (_selected(1),)
    components = _components()[:1]
    sources = _version_sources(claims, _components())
    if mutation == "missing":
        sources.pop((claims[0].claim_id, components[0].ref))
    else:
        sources[(999, components[0].ref)] = None

    with pytest.raises(AssessmentInputValidationError, match="exactly cover"):
        _preparer().prepare(
            selection_coverage=_coverage(claims),
            components=components,
            version_sources=sources,
        )


def test_none_is_a_valid_explicit_version_source():
    claim = _selected(1)
    component = _components()[3]
    prepared = _preparer().prepare(
        selection_coverage=_coverage((claim,)),
        components=(component,),
        version_sources={(claim.claim_id, component.ref): None},
    )

    assert len(prepared) == 1
    assert prepared[0].applicability.version_evaluation.version_source is None
    assert prepared[0].applicability.version_evaluation.inventory_version is None


def test_incomplete_coverage_keeps_selected_claims_and_does_not_invent_negative_result():
    claim = _selected(1)
    component = _components()[0]
    coverage = _coverage((claim,), incomplete=True)
    assert coverage.coverage_complete is False
    assert coverage.has_current_claims is True
    assert coverage.entries[0].selection_status is SelectionCoverageStatus.SELECTED
    assert coverage.entries[1].selection_status is SelectionCoverageStatus.MISSING_EXTRACTION

    prepared = _preparer().prepare(
        selection_coverage=coverage,
        components=(component,),
        version_sources={(claim.claim_id, component.ref): InventoryVersionSource.DISTRIBUTION},
    )

    assert len(prepared) == 1
    assert prepared[0].selected_claim == claim
    # The preparer returns an applicability assessment, not a coverage verdict;
    # unavailable comparator/scheme evidence remains UNKNOWN rather than FALSE.
    assert prepared[0].applicability.truth.value == "unknown"


def test_assessment_policy_and_version_policy_must_have_same_version():
    matcher = ProductMatcher()
    evaluator = ClaimApplicabilityEvaluator(matcher, VersionComparatorRegistry())
    with pytest.raises(AssessmentInputValidationError, match="versions must match"):
        ClaimContextPreparer(
            applicability_evaluator=evaluator,
            assessment_policy=_policy(),
            version_interpretation_policy=VersionInterpretationPolicy("other-v1"),
        )


def test_selection_coverage_policy_version_must_match_assessment_policy():
    claim = _selected(1)
    coverage = build_selection_coverage(
        vulnerability_id=VULNERABILITY_ID,
        assessment_policy_version="other-v1",
        expectations=(_expectation(),),
        selection_results=(
            ClaimSelectionResult(
                VULNERABILITY_ID,
                EXTRACTOR_CODE,
                EXTRACTOR_VERSION,
                (_record_result(20, claims=(claim,)),),
                True,
                True,
            ),
        ),
    )

    with pytest.raises(AssessmentIntegrityError, match="does not match AssessmentPolicy"):
        _preparer().prepare(
            selection_coverage=coverage,
            components=(_components()[0],),
            version_sources={
                (claim.claim_id, _components()[0].ref): InventoryVersionSource.DISTRIBUTION
            },
        )


def test_missing_or_extra_version_source_keys_do_not_get_implicit_defaults():
    claim = _selected(1)
    component = _components()[0]
    for sources in ({}, {(claim.claim_id, component.ref): None, (99, component.ref): None}):
        with pytest.raises(AssessmentInputValidationError, match="exactly cover"):
            _preparer().prepare(
                selection_coverage=_coverage((claim,)),
                components=(component,),
                version_sources=sources,
            )


