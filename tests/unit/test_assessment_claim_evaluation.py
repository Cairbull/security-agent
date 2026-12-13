from dataclasses import FrozenInstanceError, replace

import pytest

from security_agent.assessment.claim_evaluation import (
    ApplicabilityTruth,
    ClaimApplicabilityEvaluator,
    ClaimApplicabilityInput,
    ClaimData,
    ClaimDecisionBasis,
    ClaimEvaluationInput,
    ClaimEvaluator,
    ClaimOutcome,
    InventoryComponentData,
    InventoryComponentRef,
    InventoryPresence,
    InventoryVersionSource,
    VersionScopeOutcome,
)
from security_agent.assessment.claim_source_context import ClaimSourceContext
from security_agent.assessment.claim_version_scope import (
    ClaimVersionScope,
    ClaimVersionScopeBuilder,
    ClaimVersionScopeInput,
    ScopeKind,
    VersionDomain,
    VersionInterpretationPolicy,
    VersionInterpretationRule,
)
from security_agent.assessment.condition_evaluation import (
    ClaimConditionContextResult,
    ConditionEvaluationInput,
    ConditionEvaluator,
    ConditionLeafResult,
    ConditionStructure,
    ConditionTruth,
    ConfigurationConditionInput,
    ExpressionCompleteness,
    LeafConditionInput,
    LogicalOperator,
    NodeConditionInput,
    SourceFieldValue,
    UnknownConditionInput,
)
from security_agent.assessment.product_matching import (
    ClaimAliasRule,
    InventoryAliasRule,
    InventoryProductIdentity,
    ProductMatcher,
)
from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.selection_coverage import ClaimSemanticRole
from security_agent.assessment.version_comparison import (
    VersionComparisonOutcome,
    VersionComparisonResult,
    VersionComparatorRegistry,
    VersionValue,
)
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)


PRODUCT_KEY = "https://example.invalid/products/example"
CPE0 = "cpe:2.3:a:vendor:product:1:*:*:*:*:*:*:*"
CPE1 = "cpe:2.3:a:vendor:product:2:*:*:*:*:*:*:*"


class NumericComparator:
    scheme = "numeric-test-v1"

    def compare(self, left, right):
        a, b = int(left.value), int(right.value)
        outcome = VersionComparisonOutcome.LESS if a < b else VersionComparisonOutcome.GREATER if a > b else VersionComparisonOutcome.EQUAL
        return VersionComparisonResult(outcome, None, "Compared numeric fixture versions.")


def _matcher():
    return ProductMatcher(
        (InventoryAliasRule("inv", PRODUCT_KEY, "nginx", package_name="pkg", installation_source="apt"),),
        (ClaimAliasRule("claim", PRODUCT_KEY, "vendor", "product"),),
    )


def _registry():
    registry = VersionComparatorRegistry()
    registry.register(NumericComparator())
    return registry


def _context(match_index=0, *, config_index=0, node_index=0, config_operator="OR", config_negate=False, node_operator="OR", node_negate=False, match_id="match-{}"):
    value = {
        "configuration_index": config_index,
        "node_index": node_index,
        "node_operator": node_operator,
        "cpe_match_index": match_index,
    }
    if config_operator is not ...:
        value["configuration_operator"] = config_operator
    if config_negate is not ...:
        value["configuration_negate"] = config_negate
    if node_negate is not ...:
        value["node_negate"] = node_negate
    if match_id is not ...:
        value["match_criteria_id"] = match_id.format(match_index)
    return value


def _selected_claim(
    claim_id=100,
    *,
    lower="1",
    lower_inclusive=True,
    upper=None,
    upper_inclusive=None,
    fixed=None,
    scheme="numeric-test-v1",
    match_index=0,
    vulnerable=True,
    parser_status=ClaimParserStatus.PARSED,
    context=None,
    node_index=0,
    config_index=0,
    node_operator="OR",
    config_operator="OR",
    source_locator=None,
):
    cpe = CPE0 if match_index == 0 else CPE1
    draft = AffectedProductClaimDraft(
        vendor="vendor", product="product", vulnerable=vulnerable,
        cpe_2_3=cpe, ecosystem=None, package_identifier=None,
        version_scheme=scheme, version_expression=None,
        lower_version=lower, lower_inclusive=lower_inclusive,
        upper_version=upper, upper_inclusive=upper_inclusive,
        fixed_versions=fixed, parser_status=parser_status,
        source_locator=source_locator or "/configurations/{}/nodes/{}/cpeMatch/{}".format(config_index, node_index, match_index),
        configuration_context=context if context is not None else _context(
            match_index, config_index=config_index, node_index=node_index,
            config_operator=config_operator, node_operator=node_operator,
        ),
    )
    return SelectedClaim(claim_id, 1, 10, 20, 30, draft)


def _component(
    *,
    component_id=44,
    component_type="nginx",
    virtual=False,
    presence=InventoryPresence.PRESENT,
    package_version=VersionValue("2", "numeric-test-v1"),
    upstream_version=VersionValue("0", "numeric-test-v1"),
    distribution_version=None,
):
    return InventoryComponentData(
        InventoryComponentRef(component_id, component_type, virtual, 1),
        presence,
        InventoryProductIdentity(
            component_type,
            package_name="pkg" if presence is InventoryPresence.PRESENT and not virtual else None,
            installation_source="apt" if presence is InventoryPresence.PRESENT and not virtual else None,
        ),
        distribution_version=distribution_version,
        package_version=package_version,
        upstream_version=upstream_version,
    )


TEST_SOURCE_CODE = "test-source"
TEST_EXTRACTOR_CODE = "test-extractor"
TEST_EXTRACTOR_VERSION = "1"
TEST_POLICY_VERSION = "scope-test-v1"


def _scope_for_claim(claim):
    """Build the scope the production builder derives from the Claim draft.

    A RANGE interpretation rule whose scheme matches the draft is used so the
    helper mirrors what ClaimContextPreparer would hand the evaluator.
    """
    scheme = claim.claim.version_scheme
    domain = VersionDomain.CPE_2_3 if scheme == "cpe-2.3" else VersionDomain.PACKAGE
    source_context = ClaimSourceContext(
        selected_claim=claim,
        source_code=TEST_SOURCE_CODE,
        revision_number=1,
        extractor_code=TEST_EXTRACTOR_CODE,
        extractor_version=TEST_EXTRACTOR_VERSION,
        semantic_role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )
    policy = VersionInterpretationPolicy(
        TEST_POLICY_VERSION,
        (
            VersionInterpretationRule(
                interpretation_rule_id="test-range-rule",
                source_code=TEST_SOURCE_CODE,
                extractor_code=TEST_EXTRACTOR_CODE,
                extractor_version=TEST_EXTRACTOR_VERSION,
                kind=ScopeKind.RANGE,
                domain=domain,
                version_scheme=scheme,
            ),
        ),
    )
    return ClaimVersionScopeBuilder(policy).build(
        ClaimVersionScopeInput(
            selected_claim=claim,
            source_context=source_context,
            policy_version=TEST_POLICY_VERSION,
        )
    )


def _applicability(claim=None, component=None, *, matcher=None, registry=None, version_source=InventoryVersionSource.PACKAGE, scope=None):
    claim = ClaimData(claim or _selected_claim())
    component = component or _component()
    resolved_scope = scope if scope is not None else _scope_for_claim(claim.selected_claim)
    return ClaimApplicabilityEvaluator(matcher or _matcher(), registry or _registry()).evaluate(
        ClaimApplicabilityInput(claim, component, resolved_scope, version_source)
    )


def _point_scope(claim, point_version, *, version_scheme="numeric-test-v1", domain=VersionDomain.PACKAGE):
    return _scope_for(
        claim,
        kind=ScopeKind.POINT,
        domain=domain,
        version_scheme=version_scheme,
        point_version=point_version,
        interpretation_rule_id="test-point-rule",
        reason_code="version_point_interpreted_by_policy",
        assertion_fields=("version_expression",),
    )


def _range_scope(claim, *, lower=None, lower_inclusive=None, upper=None, upper_inclusive=None, version_scheme="numeric-test-v1", domain=VersionDomain.PACKAGE):
    fields = []
    if lower is not None:
        fields.append("lower_version")
    if lower_inclusive is not None:
        fields.append("lower_inclusive")
    if upper is not None:
        fields.append("upper_version")
    if upper_inclusive is not None:
        fields.append("upper_inclusive")
    return _scope_for(
        claim,
        kind=ScopeKind.RANGE,
        domain=domain,
        version_scheme=version_scheme,
        lower_bound=lower,
        lower_inclusive=lower_inclusive,
        upper_bound=upper,
        upper_inclusive=upper_inclusive,
        interpretation_rule_id="test-range-rule",
        reason_code="version_range_interpreted_by_policy",
        assertion_fields=tuple(fields),
    )


def _unsupported_scope(claim, reason_code, *, assertion_fields=("fixed_versions",), version_scheme="numeric-test-v1", domain=VersionDomain.PACKAGE):
    return _scope_for(
        claim,
        kind=ScopeKind.UNSUPPORTED,
        domain=domain,
        version_scheme=version_scheme,
        interpretation_rule_id="test-unsupported-rule",
        reason_code=reason_code,
        assertion_fields=assertion_fields,
    )


def _scope_for(claim, **overrides):
    values = dict(
        claim_id=claim.claim_id,
        kind=ScopeKind.UNSPECIFIED,
        domain=VersionDomain.UNKNOWN,
        version_scheme=None,
        point_version=None,
        lower_bound=None,
        upper_bound=None,
        lower_inclusive=None,
        upper_inclusive=None,
        source_code="test-source",
        source_record_id=claim.source_record_id,
        source_record_revision_id=claim.source_record_revision_id,
        extraction_id=claim.extraction_id,
        extractor_code="test-extractor",
        extractor_version="1",
        source_locator=claim.claim.source_locator,
        policy_version="scope-test-v1",
        interpretation_rule_id=None,
        reason_code="version_assertion_absent",
        assertion_fields=(),
    )
    values.update(overrides)
    return ClaimVersionScope(**values)


def _source_field(value, *, present=True, valid=True):
    return SourceFieldValue(present, value if present else None, valid)


def _leaf_input(index, *, match_id=None, vulnerable=True, criteria=None, config=0, node=0):
    cpe = CPE0 if index == 0 else CPE1
    return LeafConditionInput(
        index,
        "/configurations/{}/nodes/{}/cpeMatch/{}".format(config, node, index),
        _source_field(cpe if criteria is None else criteria),
        _source_field("match-{}".format(index) if match_id is None else match_id),
        _source_field(vulnerable),
    )


def _condition_input(
    results, leaves, *, completeness=ExpressionCompleteness.COMPLETE,
    config_operator="OR", config_negate=False, node_operator="OR",
    node_completeness=ExpressionCompleteness.COMPLETE,
    config_completeness=ExpressionCompleteness.COMPLETE,
):
    ref = results[0].component
    config_field = SourceFieldValue.absent() if config_operator is ... else _source_field(config_operator)
    negate_field = SourceFieldValue.absent() if config_negate is ... else _source_field(config_negate)
    node = NodeConditionInput(
        0,
        _source_field(node_operator),
        tuple(leaves),
        _source_field(False),
        node_completeness,
        cpe_match_count=max((leaf.cpe_match_index for leaf in leaves), default=-1) + 1,
    )
    config = ConfigurationConditionInput(0, (node,), config_field, negate_field, config_completeness)
    return ConditionEvaluationInput(
        1, 10, 20, 30, ref, (config,), tuple(results), completeness
    )


def _final_input(applicability, leaf=None, *, completeness=ExpressionCompleteness.COMPLETE, context_result=None):
    if context_result is None:
        truth = (
            leaf.truth
            if leaf is not None and completeness is ExpressionCompleteness.COMPLETE
            else ConditionTruth.UNKNOWN
        )
        selected = applicability.claim.selected_claim
        ref = applicability.component
        context_result = ClaimConditionContextResult(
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
            leaf_truth=leaf.truth if leaf is not None else ConditionTruth.UNKNOWN,
            configuration_truth=truth,
            claim_context_truth=truth,
            completeness=completeness,
            reason_code="fixture_context",
            explanation="Fixture logical context.",
            structure=ConditionStructure.SOURCE_TREE,
        )
    return ClaimEvaluationInput(
        applicability, context_result, _source_context_for(applicability)
    )


def _source_context_for(applicability):
    return ClaimSourceContext(
        selected_claim=applicability.claim.selected_claim,
        source_code=TEST_SOURCE_CODE,
        revision_number=1,
        extractor_code=TEST_EXTRACTOR_CODE,
        extractor_version=TEST_EXTRACTOR_VERSION,
        semantic_role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )


def _condition_leaf(applicability, truth=ConditionTruth.TRUE, *, claim_id=None, component=None, source_locator=None, mapping_reason="exact_source_locator"):
    selected = applicability.claim.selected_claim
    ref = component or applicability.component
    return ConditionLeafResult(
        configuration_index=0,
        node_index=0,
        cpe_match_index=0,
        source_locator=source_locator or applicability.source_locator,
        claim_id=applicability.claim_id if claim_id is None else claim_id,
        vulnerability_id=selected.vulnerability_id,
        source_record_id=selected.source_record_id,
        source_record_revision_id=selected.source_record_revision_id,
        extraction_id=selected.extraction_id,
        component_id=ref.component_id,
        component_type=ref.component_type,
        component_is_virtual=ref.is_virtual,
        truth=truth,
        mapping_reason=mapping_reason,
    )


def test_applicability_is_computed_before_condition_tree_and_uses_bound_claim_identity():
    result = _applicability()
    assert result.truth is ApplicabilityTruth.TRUE
    assert result.claim_id == 100
    assert result.source_locator.endswith("/0")
    assert result.version_evaluation.outcome is VersionScopeOutcome.WITHIN_SCOPE


def test_claim_identity_is_derived_from_selected_claim_without_separate_mismatch_input():
    claim = _selected_claim()
    result = _applicability(claim)
    assert result.claim.identity.vendor == claim.claim.vendor
    assert result.claim.identity.product == claim.claim.product


def test_inventory_identity_component_type_mismatch_is_rejected():
    with pytest.raises(ValueError, match="component_type"):
        InventoryComponentData(
            InventoryComponentRef(44, "nginx", False, 1), InventoryPresence.PRESENT,
            InventoryProductIdentity("operating_system", distribution_name="Ubuntu"),
        )


def test_component_id_type_and_virtual_flag_are_both_preserved():
    result = _applicability(component=_component(component_id=None, virtual=True, presence=InventoryPresence.UNKNOWN, package_version=None, upstream_version=None))
    assert result.component.component_id is None
    assert result.component.component_type == "nginx"
    assert result.component.is_virtual is True
    assert result.component.inventory_snapshot_id == 1


def test_component_ref_requires_positive_snapshot_id_and_rejects_bool():
    with pytest.raises(ValueError, match="inventory_snapshot_id"):
        InventoryComponentRef(44, "nginx", False, 0)
    with pytest.raises(ValueError, match="inventory_snapshot_id"):
        InventoryComponentRef(44, "nginx", False, True)


def test_component_ref_rejects_ambiguous_none_id_without_virtual_flag():
    with pytest.raises(ValueError, match="virtual components"):
        InventoryComponentRef(None, "nginx", False, 1)


def test_missing_presence_requires_virtual_slot_marker():
    with pytest.raises(ValueError, match="virtual component slot"):
        InventoryComponentData(
            InventoryComponentRef(44, "nginx", False, 1),
            InventoryPresence.MISSING,
            InventoryProductIdentity("nginx"),
        )


def test_package_and_upstream_versions_remain_independent():
    package = _applicability(version_source=InventoryVersionSource.PACKAGE)
    upstream = _applicability(version_source=InventoryVersionSource.UPSTREAM)
    assert package.version_evaluation.inventory_version.value == "2"
    assert package.version_evaluation.version_source is InventoryVersionSource.PACKAGE
    assert package.truth is ApplicabilityTruth.TRUE
    assert upstream.version_evaluation.inventory_version.value == "0"
    assert upstream.version_evaluation.version_source is InventoryVersionSource.UPSTREAM
    assert upstream.truth is ApplicabilityTruth.FALSE


def test_wrong_version_source_component_type_is_rejected():
    claim = ClaimData(_selected_claim())
    with pytest.raises(ValueError, match="requires an operating_system"):
        ClaimApplicabilityInput(
            claim,
            _component(),
            _scope_for_claim(claim.selected_claim),
            InventoryVersionSource.DISTRIBUTION,
        )


def test_applicability_input_accepts_matching_version_scope():
    claim = ClaimData(_selected_claim())
    component = _component()
    scope = _scope_for(claim.selected_claim)
    by_keyword = ClaimApplicabilityInput(
        claim=claim,
        component=component,
        version_scope=scope,
        version_source=InventoryVersionSource.PACKAGE,
    )
    assert by_keyword.version_scope is scope
    positional = ClaimApplicabilityInput(claim, component, scope)
    assert positional.version_scope is scope
    assert positional.version_source is None
    with_source = ClaimApplicabilityInput(claim, component, scope, InventoryVersionSource.PACKAGE)
    assert with_source.version_source is InventoryVersionSource.PACKAGE


@pytest.mark.parametrize("scope_value", [None, "scope", object()])
def test_applicability_input_rejects_invalid_version_scope_type(scope_value):
    with pytest.raises(TypeError, match="version_scope must be a ClaimVersionScope"):
        ClaimApplicabilityInput(
            ClaimData(_selected_claim()),
            _component(),
            scope_value,
            InventoryVersionSource.PACKAGE,
        )


def test_applicability_input_rejects_version_source_without_scope():
    with pytest.raises(TypeError, match="version_scope must be a ClaimVersionScope"):
        ClaimApplicabilityInput(
            ClaimData(_selected_claim()),
            _component(),
            InventoryVersionSource.PACKAGE,
        )


@pytest.mark.parametrize(
    "mismatch",
    [
        {"claim_id": 999},
        {"source_record_id": 999},
        {"source_record_revision_id": 999},
        {"extraction_id": 999},
        {"source_locator": "/other/locator"},
    ],
)
def test_applicability_input_rejects_version_scope_provenance_mismatch(mismatch):
    selected = _selected_claim()
    scope = _scope_for(selected, **mismatch)
    with pytest.raises(ValueError, match="version_scope provenance must match"):
        ClaimApplicabilityInput(
            ClaimData(selected),
            _component(),
            scope,
            InventoryVersionSource.PACKAGE,
        )


def test_unmapped_version_or_cpe_scheme_is_unknown():
    unknown = _applicability(version_source=None)
    cpe = _applicability(_selected_claim(scheme="cpe-2.3"))
    assert unknown.truth is ApplicabilityTruth.UNKNOWN
    assert cpe.truth is ApplicabilityTruth.UNKNOWN


def test_fixed_version_equality_does_not_override_confirmed_version_bounds():
    claim = _selected_claim(fixed=("2",), lower="1", lower_inclusive=True)

    result = _applicability(claim)

    assert result.version_evaluation.outcome is VersionScopeOutcome.WITHIN_SCOPE
    final = ClaimEvaluator().evaluate(_final_input(result, _condition_leaf(result)))
    assert final.outcome is ClaimOutcome.AFFECTED
    assert final.decision_basis is ClaimDecisionBasis.SOURCE_APPLICABILITY_ASSERTION


def test_fixed_versions_without_bounds_remain_unknown():
    claim = _selected_claim(fixed=("2",), lower=None)

    result = _applicability(claim)

    assert result.truth is ApplicabilityTruth.UNKNOWN
    assert result.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
    assert result.version_evaluation.reason_code == "fixed_versions_semantics_unsupported"
    final = ClaimEvaluator().evaluate(_final_input(result, None))
    assert final.outcome is ClaimOutcome.UNKNOWN
    assert final.decision_basis is ClaimDecisionBasis.INSUFFICIENT_EVIDENCE


def test_fixed_versions_do_not_require_or_use_an_unregistered_comparator():
    claim = ClaimData(_selected_claim(fixed=("2",), lower=None))
    applicability = ClaimApplicabilityEvaluator(_matcher(), VersionComparatorRegistry()).evaluate(
        ClaimApplicabilityInput(
            claim,
            _component(),
            _scope_for_claim(claim.selected_claim),
            InventoryVersionSource.PACKAGE,
        )
    )

    assert applicability.truth is ApplicabilityTruth.UNKNOWN
    assert applicability.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
    assert applicability.version_evaluation.comparisons == ()


def test_point_equality_is_within_scope():
    claim = _selected_claim()
    result = _applicability(claim=claim, scope=_point_scope(claim, "2"))
    assert result.version_evaluation.outcome is VersionScopeOutcome.WITHIN_SCOPE
    assert result.version_evaluation.reason_code == "inventory_version_within_claim_scope"
    assert result.truth is ApplicabilityTruth.TRUE


def test_point_inventory_below_and_above_is_outside_scope():
    claim = _selected_claim()
    below = _applicability(claim=claim, scope=_point_scope(claim, "5"))
    above = _applicability(claim=claim, scope=_point_scope(claim, "1"))
    assert below.version_evaluation.outcome is VersionScopeOutcome.OUTSIDE_SCOPE
    assert below.version_evaluation.reason_code == "inventory_version_outside_claim_bounds"
    assert below.truth is ApplicabilityTruth.FALSE
    assert above.version_evaluation.outcome is VersionScopeOutcome.OUTSIDE_SCOPE
    assert above.truth is ApplicabilityTruth.FALSE


def test_point_missing_comparator_is_unknown():
    claim = _selected_claim()
    result = _applicability(
        claim=claim,
        scope=_point_scope(claim, "2"),
        registry=VersionComparatorRegistry(),
    )
    assert result.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
    assert result.version_evaluation.reason_code == "version_point_comparison_unsupported"
    assert result.truth is ApplicabilityTruth.UNKNOWN


def test_range_inside_bounds_is_within_scope():
    claim = _selected_claim()
    scope = _range_scope(claim, lower="1", lower_inclusive=True, upper="3", upper_inclusive=True)
    result = _applicability(claim=claim, scope=scope)
    assert result.version_evaluation.outcome is VersionScopeOutcome.WITHIN_SCOPE
    assert result.version_evaluation.reason_code == "inventory_version_within_claim_scope"
    assert result.truth is ApplicabilityTruth.TRUE


def test_range_outside_either_boundary_is_outside_scope():
    claim = _selected_claim()
    scope = _range_scope(claim, lower="1", lower_inclusive=True, upper="3", upper_inclusive=True)
    below = _applicability(claim=claim, scope=scope, component=_component(package_version=VersionValue("0", "numeric-test-v1")))
    above = _applicability(claim=claim, scope=scope, component=_component(package_version=VersionValue("4", "numeric-test-v1")))
    assert below.version_evaluation.outcome is VersionScopeOutcome.OUTSIDE_SCOPE
    assert above.version_evaluation.outcome is VersionScopeOutcome.OUTSIDE_SCOPE
    assert below.truth is ApplicabilityTruth.FALSE
    assert above.truth is ApplicabilityTruth.FALSE


def test_range_inclusive_and_exclusive_boundary_behavior():
    claim = _selected_claim()
    component = _component(package_version=VersionValue("2", "numeric-test-v1"))
    lower_inclusive = _applicability(claim=claim, component=component, scope=_range_scope(claim, lower="2", lower_inclusive=True))
    lower_exclusive = _applicability(claim=claim, component=component, scope=_range_scope(claim, lower="2", lower_inclusive=False))
    assert lower_inclusive.version_evaluation.outcome is VersionScopeOutcome.WITHIN_SCOPE
    assert lower_exclusive.version_evaluation.outcome is VersionScopeOutcome.OUTSIDE_SCOPE
    upper_inclusive = _applicability(claim=claim, component=component, scope=_range_scope(claim, upper="2", upper_inclusive=True))
    upper_exclusive = _applicability(claim=claim, component=component, scope=_range_scope(claim, upper="2", upper_inclusive=False))
    assert upper_inclusive.version_evaluation.outcome is VersionScopeOutcome.WITHIN_SCOPE
    assert upper_exclusive.version_evaluation.outcome is VersionScopeOutcome.OUTSIDE_SCOPE


def test_version_scheme_mismatch_is_unknown():
    claim = _selected_claim()
    scope = _range_scope(claim, lower="1", lower_inclusive=True, version_scheme="other-scheme")
    result = _applicability(claim=claim, scope=scope)
    assert result.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
    assert result.version_evaluation.reason_code == "version_schemes_incompatible"
    assert result.truth is ApplicabilityTruth.UNKNOWN


def test_missing_comparator_is_unknown_with_comparator_explanation():
    claim = _selected_claim()
    scope = _range_scope(claim, lower="1", lower_inclusive=True)
    result = _applicability(claim=claim, scope=scope, registry=VersionComparatorRegistry())
    assert result.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
    assert result.version_evaluation.reason_code == "version_boundary_comparison_unsupported"
    assert result.version_evaluation.explanation == "No comparator is registered for this version scheme."


def test_unspecified_scope_is_unknown_with_scope_reason():
    claim = _selected_claim()
    scope = _scope_for(claim)
    assert scope.kind is ScopeKind.UNSPECIFIED
    result = _applicability(claim=claim, scope=scope)
    assert result.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
    assert result.version_evaluation.reason_code == scope.reason_code
    assert result.version_evaluation.comparisons == ()
    assert result.truth is ApplicabilityTruth.UNKNOWN


def test_unsupported_scope_is_unknown_with_scope_reason():
    claim = _selected_claim()
    scope = _unsupported_scope(
        claim,
        "cpe_version_any_unsupported",
        assertion_fields=("cpe_2_3",),
        version_scheme="cpe-2.3",
        domain=VersionDomain.CPE_2_3,
    )
    result = _applicability(claim=claim, scope=scope)
    assert result.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
    assert result.version_evaluation.reason_code == "cpe_version_any_unsupported"
    assert result.version_evaluation.comparisons == ()
    assert result.truth is ApplicabilityTruth.UNKNOWN


def test_inventory_version_missing_with_interpreted_scope():
    claim = _selected_claim()
    scope = _range_scope(claim, lower="1", lower_inclusive=True)
    result = _applicability(claim=claim, scope=scope, version_source=None)
    assert result.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
    assert result.version_evaluation.reason_code == "inventory_version_missing"


def test_uninterpreted_scope_reason_wins_over_missing_inventory_version():
    claim = _selected_claim()
    scopes = (
        _scope_for(claim),
        _unsupported_scope(
            claim,
            "cpe_version_any_unsupported",
            assertion_fields=("cpe_2_3",),
            version_scheme="cpe-2.3",
            domain=VersionDomain.CPE_2_3,
        ),
    )
    for scope in scopes:
        result = _applicability(claim=claim, scope=scope, version_source=None)
        assert result.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
        assert result.version_evaluation.reason_code == scope.reason_code
        assert result.version_evaluation.reason_code != "inventory_version_missing"


def test_version_comparison_never_produces_not_affected():
    claim = _selected_claim()
    outside = _applicability(claim=claim, scope=_range_scope(claim, lower="5", lower_inclusive=True))
    outside_final = ClaimEvaluator().evaluate(_final_input(outside, None))
    assert outside.version_evaluation.outcome is VersionScopeOutcome.OUTSIDE_SCOPE
    assert outside_final.outcome is ClaimOutcome.NOT_APPLICABLE
    assert outside_final.outcome is not ClaimOutcome.NOT_AFFECTED
    unknown = _applicability(claim=claim, scope=_scope_for(claim))
    unknown_final = ClaimEvaluator().evaluate(_final_input(unknown, None))
    assert unknown.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
    assert unknown_final.outcome is ClaimOutcome.UNKNOWN
    assert unknown_final.outcome is not ClaimOutcome.NOT_AFFECTED


def test_cpe_2_3_scope_without_compatible_comparator_is_unknown():
    claim = _selected_claim()
    scope = _range_scope(
        claim,
        lower="1",
        lower_inclusive=True,
        version_scheme="cpe-2.3",
        domain=VersionDomain.CPE_2_3,
    )
    result = _applicability(claim=claim, scope=scope)
    assert result.version_evaluation.outcome is VersionScopeOutcome.UNKNOWN
    assert result.version_evaluation.reason_code == "version_schemes_incompatible"
    assert result.truth is ApplicabilityTruth.UNKNOWN


def test_parser_status_precedes_version_scope():
    claim = _selected_claim(parser_status=ClaimParserStatus.UNSUPPORTED)
    result = _applicability(claim)
    assert result.truth is ApplicabilityTruth.UNKNOWN
    assert result.version_evaluation is None
    assert result.reason_code == "claim_parser_status_not_parsed"


def test_explicitly_absent_nginx_is_not_affected_in_final_outcome():
    result = _applicability(component=_component(presence=InventoryPresence.ABSENT, package_version=None, upstream_version=None))
    assert result.truth is ApplicabilityTruth.FALSE
    final = ClaimEvaluator().evaluate(_final_input(result, None))
    assert final.outcome is ClaimOutcome.NOT_AFFECTED
    assert final.decision_basis is ClaimDecisionBasis.INVENTORY_STATE
    assert final.inventory_presence is InventoryPresence.ABSENT
    assert final.applicability.inventory_presence is InventoryPresence.ABSENT
    assert final.applicability.product_match is None
    assert final.component_id == 44


@pytest.mark.parametrize("presence", (InventoryPresence.UNKNOWN, InventoryPresence.MISSING))
def test_unknown_presence_stays_unknown(presence):
    virtual = presence is InventoryPresence.MISSING
    result = _applicability(
        component=_component(
            component_id=None if virtual else 44,
            virtual=virtual,
            presence=presence,
            package_version=None,
            upstream_version=None,
        )
    )
    assert result.truth is ApplicabilityTruth.UNKNOWN
    final = ClaimEvaluator().evaluate(_final_input(result, None))
    assert final.outcome is ClaimOutcome.UNKNOWN
    assert final.decision_basis is ClaimDecisionBasis.INVENTORY_STATE
    assert final.inventory_presence is presence


def test_present_component_state_is_retained_on_applicability_not_as_verdict_basis():
    applicability = _applicability()

    final = ClaimEvaluator().evaluate(
        _final_input(applicability, _condition_leaf(applicability))
    )

    assert final.outcome is ClaimOutcome.AFFECTED
    assert final.decision_basis is ClaimDecisionBasis.SOURCE_APPLICABILITY_ASSERTION
    assert final.inventory_presence is None
    assert final.applicability.inventory_presence is InventoryPresence.PRESENT


def test_confirmed_product_mismatch_and_version_outside_are_not_applicable():
    other_matcher = ProductMatcher(
        (InventoryAliasRule("inv", PRODUCT_KEY, "nginx", package_name="pkg", installation_source="apt"),),
        (ClaimAliasRule("claim", "https://example.invalid/products/other", "vendor", "product"),),
    )
    mismatch = _applicability(matcher=other_matcher)
    mismatch_result = ClaimEvaluator().evaluate(_final_input(mismatch, None))
    assert mismatch_result.outcome is ClaimOutcome.NOT_APPLICABLE
    assert mismatch_result.decision_basis is ClaimDecisionBasis.CLAIM_NOT_APPLICABLE
    assert mismatch_result.inventory_presence is None
    outside = _applicability(_selected_claim(lower="3"))
    outside_result = ClaimEvaluator().evaluate(_final_input(outside, None))
    assert outside_result.outcome is ClaimOutcome.NOT_APPLICABLE
    assert outside_result.decision_basis is ClaimDecisionBasis.CLAIM_NOT_APPLICABLE
    assert outside_result.inventory_presence is None


def test_incomplete_or_unknown_configuration_blocks_only_positive_claim():
    positive = _applicability()
    true_leaf = _condition_leaf(positive)
    for completeness in (ExpressionCompleteness.INCOMPLETE, ExpressionCompleteness.UNKNOWN):
        result = ClaimEvaluator().evaluate(_final_input(positive, true_leaf, completeness=completeness))
        assert result.outcome is ClaimOutcome.UNKNOWN
        assert result.decision_basis is ClaimDecisionBasis.INSUFFICIENT_EVIDENCE
        assert result.inventory_presence is None
        assert result.component_id == 44

    negative = _applicability(_selected_claim(lower="3"))
    negative_result = ClaimEvaluator().evaluate(_final_input(negative, None, completeness=ExpressionCompleteness.UNKNOWN))
    assert negative_result.outcome is ClaimOutcome.NOT_APPLICABLE
    assert negative_result.decision_basis is ClaimDecisionBasis.CLAIM_NOT_APPLICABLE


def test_unconfirmed_revision_leaf_mapping_cannot_produce_affected():
    applicability = _applicability()
    uncertain_leaf = _condition_leaf(
        applicability,
        ConditionTruth.UNKNOWN,
        source_locator=applicability.source_locator,
        mapping_reason="claim_leaf_context_mismatch",
    )
    outcome = ClaimEvaluator().evaluate(_final_input(applicability, uncertain_leaf))
    assert outcome.outcome is ClaimOutcome.UNKNOWN
    assert outcome.decision_basis is ClaimDecisionBasis.INSUFFICIENT_EVIDENCE
    assert outcome.reason_code == "claim_leaf_mapping_unconfirmed"


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"decision_basis": ClaimDecisionBasis.INVENTORY_STATE}, "require inventory_presence"),
        ({"inventory_presence": InventoryPresence.PRESENT}, "only set for INVENTORY_STATE"),
        ({"decision_basis": ClaimDecisionBasis.CLAIM_NOT_APPLICABLE}, "requires NOT_APPLICABLE"),
        ({"decision_basis": ClaimDecisionBasis.SOURCE_APPLICABILITY_ASSERTION}, "requires AFFECTED"),
    ],
)
def test_claim_evaluation_result_rejects_inconsistent_basis(changes, message):
    applicability = _applicability(_selected_claim(vulnerable=None))
    result = ClaimEvaluator().evaluate(
        _final_input(applicability, _condition_leaf(applicability))
    )

    with pytest.raises(ValueError, match=message):
        replace(result, **changes)


def test_inventory_state_basis_must_match_the_applicability_presence_evidence():
    absent = _applicability(
        component=_component(
            presence=InventoryPresence.ABSENT,
            package_version=None,
            upstream_version=None,
        )
    )
    absent_result = ClaimEvaluator().evaluate(_final_input(absent, None))
    present = _applicability()

    with pytest.raises(ValueError, match="must match applicability presence evidence"):
        replace(absent_result, applicability=present)


def test_or_configuration_false_leaf_does_not_override_true_sibling_claim():
    first = _applicability(_selected_claim(101, lower="3", match_index=0))
    second = _applicability(_selected_claim(102, lower="1", match_index=1))
    leaves = (_leaf_input(0), _leaf_input(1))
    condition_result = ConditionEvaluator().evaluate(
        _condition_input((first, second), leaves)
    )
    assert condition_result.configurations[0].truth is ConditionTruth.TRUE
    assert [item.truth for item in condition_result.leaves] == [ConditionTruth.FALSE, ConditionTruth.TRUE]
    outcomes = (
        ClaimEvaluator().evaluate(_final_input(first, context_result=condition_result.claim_contexts[0])),
        ClaimEvaluator().evaluate(_final_input(second, context_result=condition_result.claim_contexts[1])),
    )
    assert [item.outcome for item in outcomes] == [ClaimOutcome.NOT_APPLICABLE, ClaimOutcome.AFFECTED]


@pytest.mark.parametrize(
    ("truths", "operator", "expected_configuration", "expected_contexts"),
    (
        ((ApplicabilityTruth.TRUE, ApplicabilityTruth.TRUE), "AND", ConditionTruth.TRUE, (ConditionTruth.TRUE, ConditionTruth.TRUE)),
        ((ApplicabilityTruth.TRUE, ApplicabilityTruth.FALSE), "AND", ConditionTruth.FALSE, (ConditionTruth.FALSE, ConditionTruth.FALSE)),
        ((ApplicabilityTruth.TRUE, ApplicabilityTruth.UNKNOWN), "AND", ConditionTruth.UNKNOWN, (ConditionTruth.UNKNOWN, ConditionTruth.UNKNOWN)),
        ((ApplicabilityTruth.UNKNOWN, ApplicabilityTruth.UNKNOWN), "AND", ConditionTruth.UNKNOWN, (ConditionTruth.UNKNOWN, ConditionTruth.UNKNOWN)),
        ((ApplicabilityTruth.FALSE, ApplicabilityTruth.TRUE), "OR", ConditionTruth.TRUE, (ConditionTruth.FALSE, ConditionTruth.TRUE)),
        ((ApplicabilityTruth.UNKNOWN, ApplicabilityTruth.TRUE), "OR", ConditionTruth.TRUE, (ConditionTruth.UNKNOWN, ConditionTruth.TRUE)),
        ((ApplicabilityTruth.FALSE, ApplicabilityTruth.FALSE), "OR", ConditionTruth.FALSE, (ConditionTruth.FALSE, ConditionTruth.FALSE)),
        ((ApplicabilityTruth.UNKNOWN, ApplicabilityTruth.FALSE), "OR", ConditionTruth.UNKNOWN, (ConditionTruth.UNKNOWN, ConditionTruth.FALSE)),
    ),
)
def test_claim_context_follows_single_node_and_or_tree(truths, operator, expected_configuration, expected_contexts):
    ranges = {
        ApplicabilityTruth.TRUE: "1",
        ApplicabilityTruth.FALSE: "3",
        ApplicabilityTruth.UNKNOWN: None,
    }
    claims = tuple(
        _applicability(
            _selected_claim(101 + index, lower=ranges[truth], match_index=index,
                            node_operator=operator),
            version_source=None if truth is ApplicabilityTruth.UNKNOWN else InventoryVersionSource.PACKAGE,
        )
        for index, truth in enumerate(truths)
    )
    condition = ConditionEvaluator().evaluate(
        _condition_input(claims, tuple(_leaf_input(i) for i in range(2)), node_operator=operator)
    )
    assert condition.configurations[0].truth is expected_configuration
    assert tuple(item.claim_context_truth for item in condition.claim_contexts) == expected_contexts
    outcomes = tuple(
        ClaimEvaluator().evaluate(_final_input(claim, context_result=context))
        for claim, context in zip(claims, condition.claim_contexts)
    )
    assert all(item.outcome is not ClaimOutcome.AFFECTED for item in outcomes if item.condition_context.claim_context_truth is not ConditionTruth.TRUE)
    assert tuple(item.outcome for item in outcomes) == tuple(
        ClaimOutcome.AFFECTED if context is ConditionTruth.TRUE
        else ClaimOutcome.NOT_APPLICABLE if context is ConditionTruth.FALSE
        else ClaimOutcome.UNKNOWN
        for context in expected_contexts
    )


def test_true_claim_in_and_is_blocked_by_false_required_sibling():
    claim_a = _applicability(_selected_claim(101, match_index=0, node_operator="AND"))
    claim_b = _applicability(_selected_claim(102, lower="3", match_index=1, node_operator="AND"))
    result = ConditionEvaluator().evaluate(_condition_input(
        (claim_a, claim_b), (_leaf_input(0), _leaf_input(1)), node_operator="AND"
    ))
    assert result.configurations[0].truth is ConditionTruth.FALSE
    assert ClaimEvaluator().evaluate(_final_input(claim_a, context_result=result.claim_contexts[0])).outcome is not ClaimOutcome.AFFECTED


def test_true_claim_in_and_is_blocked_by_unknown_required_sibling():
    claim_a = _applicability(_selected_claim(101, match_index=0, node_operator="AND"))
    claim_b = _applicability(_selected_claim(102, match_index=1, node_operator="AND"), version_source=None)
    result = ConditionEvaluator().evaluate(_condition_input(
        (claim_a, claim_b), (_leaf_input(0), _leaf_input(1)), node_operator="AND"
    ))
    assert result.configurations[0].truth is ConditionTruth.UNKNOWN
    final = ClaimEvaluator().evaluate(_final_input(claim_a, context_result=result.claim_contexts[0]))
    assert final.outcome is ClaimOutcome.UNKNOWN


def test_unknown_or_alternative_does_not_block_true_claim_but_cannot_prove_it():
    claim_a = _applicability(_selected_claim(101, match_index=0, node_operator="OR"), version_source=None)
    claim_b = _applicability(_selected_claim(102, match_index=1, node_operator="OR"))
    result = ConditionEvaluator().evaluate(_condition_input(
        (claim_a, claim_b), (_leaf_input(0), _leaf_input(1)), node_operator="OR"
    ))
    assert result.configurations[0].truth is ConditionTruth.TRUE
    outcomes = tuple(
        ClaimEvaluator().evaluate(_final_input(claim, context_result=context)).outcome
        for claim, context in zip((claim_a, claim_b), result.claim_contexts)
    )
    assert outcomes == (ClaimOutcome.UNKNOWN, ClaimOutcome.AFFECTED)


def test_existing_locator_with_conflicting_context_blocks_sibling_affected_outcome():
    claim_a = _applicability(_selected_claim(101, match_index=0, node_operator="OR"))
    claim_b = _applicability(_selected_claim(
        102,
        match_index=1,
        node_operator="AND",
        context=_context(1, node_operator="AND"),
    ))
    result = ConditionEvaluator().evaluate(_condition_input(
        (claim_a, claim_b), (_leaf_input(0), _leaf_input(1)), node_operator="OR"
    ))

    assert result.leaves[0].mapping_reason == "exact_source_locator"
    assert result.leaves[1].mapping_reason == "claim_leaf_context_mismatch"
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert [item.claim_context_truth for item in result.claim_contexts] == [
        ConditionTruth.UNKNOWN, ConditionTruth.UNKNOWN
    ]
    assert result.claim_contexts[0].reason_code == "configuration_completeness_unlocalized"
    assert result.claim_contexts[1].reason_code == "claim_mapping_conflicting_context"
    outcomes = tuple(
        ClaimEvaluator().evaluate(_final_input(claim, context_result=context)).outcome
        for claim, context in zip((claim_a, claim_b), result.claim_contexts)
    )
    assert ClaimOutcome.AFFECTED not in outcomes
    assert outcomes == (ClaimOutcome.UNKNOWN, ClaimOutcome.UNKNOWN)


@pytest.mark.parametrize("invalid_configuration_index", (1, ..., None, "0", True))
def test_existing_locator_with_untrusted_configuration_index_blocks_expression(
    invalid_configuration_index,
):
    claim_a = _applicability(_selected_claim(101, match_index=0))
    context = _context(0)
    if invalid_configuration_index is ...:
        context.pop("configuration_index")
    else:
        context["configuration_index"] = invalid_configuration_index
    claim_x = _applicability(_selected_claim(
        102,
        match_index=0,
        context=context,
        source_locator="/configurations/0/nodes/0/cpeMatch/0",
    ))
    claim_b = _applicability(_selected_claim(103, match_index=0, config_index=1))
    configs = (
        ConfigurationConditionInput(
            0,
            (NodeConditionInput(0, _source_field("OR"), (_leaf_input(0),), _source_field(False), cpe_match_count=1),),
            _source_field("OR"), _source_field(False),
        ),
        ConfigurationConditionInput(
            1,
            (NodeConditionInput(0, _source_field("OR"), (_leaf_input(0, config=1),), _source_field(False), cpe_match_count=1),),
            _source_field("OR"), _source_field(False),
        ),
    )

    result = ConditionEvaluator().evaluate(ConditionEvaluationInput(
        1, 10, 20, 30, claim_a.component, configs, (claim_a, claim_b, claim_x),
        ExpressionCompleteness.COMPLETE,
    ))

    assert result.expression_completeness is ExpressionCompleteness.INCOMPLETE
    assert all(item.claim_context_truth is ConditionTruth.UNKNOWN for item in result.claim_contexts)
    outcome = ClaimEvaluator().evaluate(
        _final_input(claim_b, context_result=result.claim_contexts[1])
    ).outcome
    assert outcome is not ClaimOutcome.AFFECTED


@pytest.mark.parametrize(
    ("context_field", "context_value"),
    (("node_index", 1), ("cpe_match_index", 0)),
)
def test_confirmed_configuration_with_coordinate_conflict_preserves_other_configuration(
    context_field, context_value
):
    claim_a = _applicability(_selected_claim(101, match_index=0, config_index=0))
    claim_x_context = _context(1)
    claim_x_context[context_field] = context_value
    claim_x = _applicability(_selected_claim(
        102,
        match_index=1,
        config_index=0,
        context=claim_x_context,
        source_locator="/configurations/0/nodes/0/cpeMatch/1",
    ))
    claim_c = _applicability(_selected_claim(103, match_index=0, config_index=1))
    configs = (
        ConfigurationConditionInput(
            0,
            (NodeConditionInput(
                0, _source_field("OR"), (_leaf_input(0), _leaf_input(1)),
                _source_field(False), cpe_match_count=2,
            ),),
            _source_field("OR"), _source_field(False),
        ),
        ConfigurationConditionInput(
            1,
            (NodeConditionInput(0, _source_field("OR"), (_leaf_input(0, config=1),), _source_field(False), cpe_match_count=1),),
            _source_field("OR"), _source_field(False),
        ),
    )

    result = ConditionEvaluator().evaluate(ConditionEvaluationInput(
        1, 10, 20, 30, claim_a.component, configs, (claim_a, claim_x, claim_c),
        ExpressionCompleteness.COMPLETE,
    ))

    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.configurations[1].completeness is ExpressionCompleteness.COMPLETE
    assert result.claim_contexts[2].claim_context_truth is ConditionTruth.TRUE
    assert ClaimEvaluator().evaluate(
        _final_input(claim_c, context_result=result.claim_contexts[2])
    ).outcome is ClaimOutcome.AFFECTED


def test_localized_incomplete_or_branch_preserves_independent_true_leaf():
    claim = _applicability(_selected_claim(node_operator="OR"))
    result = ConditionEvaluator().evaluate(_condition_input(
        (claim,), (_leaf_input(0),), node_operator="OR",
        node_completeness=ExpressionCompleteness.INCOMPLETE,
    ))
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    final = ClaimEvaluator().evaluate(_final_input(claim, context_result=result.claim_contexts[0]))
    assert final.outcome is ClaimOutcome.AFFECTED


def test_explicit_unknown_or_branch_has_no_claim_and_does_not_hide_true_leaf():
    claim = _applicability(_selected_claim(node_operator="OR"))
    node = NodeConditionInput(
        0, _source_field("OR"), (_leaf_input(0),), _source_field(False),
        unknown_conditions=(UnknownConditionInput("/configurations/0/nodes/0/cpeMatch/1", "malformed_match"),),
        cpe_match_count=2,
    )
    config = ConfigurationConditionInput(0, (node,), _source_field("OR"), _source_field(False))
    result = ConditionEvaluator().evaluate(ConditionEvaluationInput(
        1, 10, 20, 30, claim.component, (config,), (claim,), ExpressionCompleteness.COMPLETE
    ))
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert len(result.claim_contexts) == 1
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.TRUE
    assert ClaimEvaluator().evaluate(_final_input(claim, context_result=result.claim_contexts[0])).outcome is ClaimOutcome.AFFECTED


@pytest.mark.parametrize("operator", ("OR", "AND"))
def test_global_expression_completeness_blocks_positive_context_without_changing_available_truth(operator):
    claim = _applicability(_selected_claim(node_operator=operator, config_operator=operator))
    result = ConditionEvaluator().evaluate(_condition_input(
        (claim,), (_leaf_input(0),), node_operator=operator, config_operator=operator,
        completeness=ExpressionCompleteness.UNKNOWN,
    ))
    assert result.leaves[0].truth is ConditionTruth.TRUE
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.configurations[0].completeness is ExpressionCompleteness.UNKNOWN
    assert "global_expression_incomplete" in result.diagnostics
    context = result.claim_contexts[0]
    assert context.claim_context_truth is ConditionTruth.UNKNOWN
    assert context.reason_code == "global_expression_incomplete"
    assert ClaimEvaluator().evaluate(_final_input(claim, context_result=context)).outcome is ClaimOutcome.UNKNOWN


def test_localized_incompleteness_does_not_erase_independent_false_claim():
    claim = _applicability(_selected_claim(lower="3", node_operator="AND"))
    result = ConditionEvaluator().evaluate(_condition_input(
        (claim,), (_leaf_input(0),), node_operator="AND",
        node_completeness=ExpressionCompleteness.INCOMPLETE,
    ))
    assert result.configurations[0].truth is ConditionTruth.FALSE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.FALSE
    assert ClaimEvaluator().evaluate(_final_input(claim, context_result=result.claim_contexts[0])).outcome is ClaimOutcome.NOT_APPLICABLE


@pytest.mark.parametrize("field", ("source_record_revision_id", "extraction_id", "vulnerability_id", "configuration_index"))
def test_claim_evaluation_rejects_context_from_other_provenance_or_configuration(field):
    applicability = _applicability()
    context = _final_input(applicability).condition_context
    values = {
        "source_record_revision_id": 21,
        "extraction_id": 31,
        "vulnerability_id": 2,
        "configuration_index": 1,
    }
    altered = replace(context, **{field: values[field]})
    with pytest.raises(ValueError):
        ClaimEvaluationInput(applicability, altered, _source_context_for(applicability))


def test_duplicate_locator_does_not_cross_associate_claims():
    first = _applicability(_selected_claim(101, match_index=0))
    second = _applicability(_selected_claim(102, match_index=0))
    result = ConditionEvaluator().evaluate(_condition_input(
        (first, second), (_leaf_input(0),)
    ))
    assert len(result.claim_contexts) == 2
    assert all(item.leaf_result is None for item in result.claim_contexts)
    assert all(item.claim_context_truth is ConditionTruth.UNKNOWN for item in result.claim_contexts)


def test_unmatched_claim_with_untrusted_location_blocks_positive_context_for_expression():
    claim_a = _applicability(_selected_claim(101, match_index=0))
    claim_b = _applicability(_selected_claim(
        102, match_index=1, context={
            "configuration_index": 9, "node_index": 0,
            "node_operator": "OR", "cpe_match_index": 1,
        }
    ))
    result = ConditionEvaluator().evaluate(_condition_input(
        (claim_a, claim_b), (_leaf_input(0),), config_operator="OR", node_operator="OR"
    ))
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert result.claim_contexts[0].reason_code == "unmatched_claim_location_unknown"
    assert result.claim_contexts[1].leaf_result is None
    assert ClaimEvaluator().evaluate(_final_input(claim_a, context_result=result.claim_contexts[0])).outcome is not ClaimOutcome.AFFECTED


def test_unmatched_claim_known_configuration_but_unknown_node_blocks_only_that_configuration():
    claim_a = _applicability(_selected_claim(101, match_index=0, config_operator="OR", node_operator="OR"))
    claim_b = _applicability(_selected_claim(
        102, match_index=1, context={"configuration_index": 0}, source_locator="/unknown/locator"
    ))
    config = ConfigurationConditionInput(
        0, (NodeConditionInput(0, _source_field("OR"), (_leaf_input(0),), _source_field(False), cpe_match_count=1),),
        _source_field("OR"), _source_field(False),
    )
    result = ConditionEvaluator().evaluate(ConditionEvaluationInput(
        1, 10, 20, 30, claim_a.component, (config,), (claim_a, claim_b), ExpressionCompleteness.COMPLETE
    ))
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert result.claim_contexts[0].reason_code == "configuration_completeness_unlocalized"
    assert ClaimEvaluator().evaluate(_final_input(claim_a, context_result=result.claim_contexts[0])).outcome is not ClaimOutcome.AFFECTED


def test_unmatched_claim_localized_to_separate_or_node_does_not_poison_other_configuration():
    claim_a = _applicability(_selected_claim(101, match_index=0, node_index=0, config_operator="OR", node_operator="OR"))
    claim_b = _applicability(_selected_claim(102, match_index=0, node_index=1, config_operator="OR", node_operator="OR"))
    claim_c = _applicability(_selected_claim(103, match_index=0, config_index=1, node_index=0, config_operator="OR", node_operator="OR"))
    config0 = ConfigurationConditionInput(
        0,
        (
            NodeConditionInput(0, _source_field("OR"), (_leaf_input(0, node=0),), _source_field(False), cpe_match_count=1),
            NodeConditionInput(1, _source_field("OR"), (), _source_field(False), cpe_match_count=1),
        ),
        _source_field("OR"), _source_field(False),
    )
    config1 = ConfigurationConditionInput(
        1, (NodeConditionInput(0, _source_field("OR"), (_leaf_input(0, config=1),), _source_field(False), cpe_match_count=1),),
        _source_field("OR"), _source_field(False),
    )
    result = ConditionEvaluator().evaluate(ConditionEvaluationInput(
        1, 10, 20, 30, claim_a.component, (config0, config1),
        (claim_a, claim_b, claim_c), ExpressionCompleteness.COMPLETE,
    ))
    assert [item.truth for item in result.configurations] == [ConditionTruth.TRUE, ConditionTruth.TRUE]
    assert [item.completeness for item in result.configurations] == [ExpressionCompleteness.INCOMPLETE, ExpressionCompleteness.COMPLETE]
    assert result.expression_completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.TRUE
    assert result.claim_contexts[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[1].claim_context_truth is ConditionTruth.UNKNOWN
    assert result.claim_contexts[2].claim_context_truth is ConditionTruth.TRUE
    assert ClaimEvaluator().evaluate(_final_input(claim_a, context_result=result.claim_contexts[0])).outcome is ClaimOutcome.AFFECTED
    assert ClaimEvaluator().evaluate(_final_input(claim_c, context_result=result.claim_contexts[2])).outcome is ClaimOutcome.AFFECTED


def test_localized_incomplete_and_branch_blocks_true_leaf():
    claim = _applicability(_selected_claim(node_operator="AND"))
    result = ConditionEvaluator().evaluate(_condition_input(
        (claim,), (_leaf_input(0),), node_operator="AND",
        node_completeness=ExpressionCompleteness.INCOMPLETE,
    ))
    assert result.configurations[0].truth is ConditionTruth.UNKNOWN
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert ClaimEvaluator().evaluate(_final_input(claim, context_result=result.claim_contexts[0])).outcome is ClaimOutcome.UNKNOWN


def test_configuration_incomplete_and_blocks_true_node():
    claim = _applicability(_selected_claim(config_operator="AND"))
    result = ConditionEvaluator().evaluate(_condition_input(
        (claim,), (_leaf_input(0),), config_operator="AND",
        config_completeness=ExpressionCompleteness.UNKNOWN,
    ))
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert ClaimEvaluator().evaluate(_final_input(claim, context_result=result.claim_contexts[0])).outcome is ClaimOutcome.UNKNOWN


def test_mixed_configuration_and_blocks_true_claim_inside_or_node():
    claims = (
        _applicability(_selected_claim(101, match_index=0, node_index=0, node_operator="OR", config_operator="AND")),
        _applicability(_selected_claim(102, lower="3", match_index=1, node_index=0, node_operator="OR", config_operator="AND")),
        _applicability(_selected_claim(103, match_index=0, node_index=1, node_operator="AND", config_operator="AND")),
        _applicability(_selected_claim(104, match_index=1, node_index=1, node_operator="AND", config_operator="AND"), version_source=None),
    )
    nodes = (
        NodeConditionInput(0, _source_field("OR"), (_leaf_input(0, node=0), _leaf_input(1, node=0)), _source_field(False), cpe_match_count=2),
        NodeConditionInput(1, _source_field("AND"), (_leaf_input(0, node=1), _leaf_input(1, node=1)), _source_field(False), cpe_match_count=2),
    )
    config = ConfigurationConditionInput(0, nodes, _source_field("AND"), _source_field(False))
    result = ConditionEvaluator().evaluate(ConditionEvaluationInput(
        1, 10, 20, 30, claims[0].component, (config,), claims, ExpressionCompleteness.COMPLETE
    ))
    assert result.configurations[0].truth is ConditionTruth.UNKNOWN
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert ClaimEvaluator().evaluate(_final_input(claims[0], context_result=result.claim_contexts[0])).outcome is ClaimOutcome.UNKNOWN


def test_true_sibling_or_node_does_not_prove_claim_in_false_and_node():
    claims = (
        _applicability(_selected_claim(101, match_index=0, node_index=0, node_operator="AND", config_operator="OR")),
        _applicability(_selected_claim(102, lower="3", match_index=1, node_index=0, node_operator="AND", config_operator="OR")),
        _applicability(_selected_claim(103, match_index=0, node_index=1, node_operator="OR", config_operator="OR")),
    )
    nodes = (
        NodeConditionInput(0, _source_field("AND"), (_leaf_input(0, node=0), _leaf_input(1, node=0)), _source_field(False), cpe_match_count=2),
        NodeConditionInput(1, _source_field("OR"), (_leaf_input(0, node=1),), _source_field(False), cpe_match_count=1),
    )
    config = ConfigurationConditionInput(0, nodes, _source_field("OR"), _source_field(False))
    result = ConditionEvaluator().evaluate(ConditionEvaluationInput(
        1, 10, 20, 30, claims[0].component, (config,), claims, ExpressionCompleteness.COMPLETE
    ))
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.FALSE
    assert ClaimEvaluator().evaluate(_final_input(claims[0], context_result=result.claim_contexts[0])).outcome is ClaimOutcome.NOT_APPLICABLE
    assert ClaimEvaluator().evaluate(_final_input(claims[2], context_result=result.claim_contexts[2])).outcome is ClaimOutcome.AFFECTED


def test_unsupported_negate_is_unknown_or_branch_not_global_configuration_failure():
    first = _applicability(_selected_claim(
        101, match_index=0, node_index=0, config_operator="OR",
        context=_context(0, node_index=0, config_operator="OR", node_operator="OR", node_negate=True),
    ))
    second = _applicability(_selected_claim(
        102, match_index=0, node_index=1, config_operator="OR", node_operator="OR",
    ))
    nodes = (
        NodeConditionInput(0, _source_field("OR"), (_leaf_input(0, node=0),), _source_field(True), cpe_match_count=1),
        NodeConditionInput(1, _source_field("OR"), (_leaf_input(0, node=1),), _source_field(False), cpe_match_count=1),
    )
    config = ConfigurationConditionInput(0, nodes, _source_field("OR"), _source_field(False))
    result = ConditionEvaluator().evaluate(ConditionEvaluationInput(
        1, 10, 20, 30, first.component, (config,), (first, second), ExpressionCompleteness.COMPLETE
    ))
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert result.claim_contexts[1].claim_context_truth is ConditionTruth.TRUE
    assert ClaimEvaluator().evaluate(_final_input(first, context_result=result.claim_contexts[0])).outcome is ClaimOutcome.UNKNOWN
    assert ClaimEvaluator().evaluate(_final_input(second, context_result=result.claim_contexts[1])).outcome is ClaimOutcome.AFFECTED


def test_vulnerable_false_and_null_never_prove_affected():
    false_claim = _applicability(_selected_claim(vulnerable=False))
    false_leaf = _condition_leaf(false_claim)
    assert ClaimEvaluator().evaluate(_final_input(false_claim, false_leaf)).outcome is ClaimOutcome.UNKNOWN
    null_claim = _applicability(_selected_claim(vulnerable=None, parser_status=ClaimParserStatus.INCOMPLETE))
    null_leaf = _condition_leaf(null_claim, ConditionTruth.UNKNOWN)
    assert ClaimEvaluator().evaluate(_final_input(null_claim, null_leaf)).outcome is ClaimOutcome.UNKNOWN


def test_final_input_rejects_leaf_from_other_claim_or_component():
    result = _applicability()
    context = _final_input(result).condition_context
    with pytest.raises(ValueError, match="Claim, component, and provenance"):
        ClaimEvaluationInput(
            result,
            ClaimConditionContextResult(
                **{**context.__dict__, "claim_id": 999}
            ),
            _source_context_for(result),
        )
    with pytest.raises(ValueError, match="Claim, component, and provenance"):
        ClaimEvaluationInput(
            result,
            ClaimConditionContextResult(
                **{**context.__dict__, "component_id": 45}
            ),
            _source_context_for(result),
        )


def test_claim_evaluation_result_is_immutable_and_has_component_identity():
    result = _applicability()
    leaf = _condition_leaf(result)
    outcome = ClaimEvaluator().evaluate(_final_input(result, leaf))
    with pytest.raises(FrozenInstanceError):
        outcome.component_id = 99
    assert (outcome.component_id, outcome.component_type, outcome.component_is_virtual) == (44, "nginx", False)
