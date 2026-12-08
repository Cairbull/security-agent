from copy import deepcopy
from dataclasses import replace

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
from security_agent.assessment.condition_evaluation import (
    ConditionEvaluator,
    ConditionStructureError,
    ExpressionCompleteness,
)
from security_agent.assessment.nvd_condition_input import NvdConditionInputBuilder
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
    SourceExtractorExpectation,
    build_selection_coverage,
)
from security_agent.assessment.version_comparison import VersionComparatorRegistry
from security_agent.assessment.claim_version_scope import VersionInterpretationPolicy
from security_agent.assessment.exceptions import AssessmentIntegrityError
from security_agent.vulnerability.nvd_cpe import NvdCpeExtractor


VULNERABILITY_ID = 10
SOURCE_RECORD_ID = 20
REVISION_ID = 30
REVISION_NUMBER = 4
EXTRACTION_ID = 40
POLICY_VERSION = "assessment-policy-test-v1"
EXTRACTOR_CODE = "nvd-cpe"
EXTRACTOR_VERSION = "1"
PRODUCT_KEY = "https://example.invalid/products/widget"
CRITERIA = "cpe:2.3:a:acme:widget:1:*:*:*:*:*:*:*"
MATCH_ID = "01234567-89ab-cdef-0123-456789abcdef"


def _match(version: str = "1", **overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "vulnerable": True,
        "criteria": CRITERIA.replace(":1:", ":{}:".format(version)),
        "matchCriteriaId": MATCH_ID,
    }
    value.update(overrides)
    return value


def _payload(*matches: object) -> dict[str, object]:
    return {
        "configurations": [
            {
                "operator": "AND",
                "negate": False,
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": list(matches),
                    }
                ],
            }
        ]
    }


def _coverage(payload: dict[str, object], *, drafts=None, empty=False):
    if drafts is None:
        drafts = NvdCpeExtractor().extract(payload).claims
    selected = tuple(
        SelectedClaim(
            claim_id=index + 100,
            vulnerability_id=VULNERABILITY_ID,
            source_record_id=SOURCE_RECORD_ID,
            source_record_revision_id=REVISION_ID,
            extraction_id=EXTRACTION_ID,
            claim=draft,
        )
        for index, draft in enumerate(drafts)
    )
    status = SelectionStatus.COMPLETED_EMPTY if empty else SelectionStatus.SELECTED
    record = SourceRecordSelectionResult(
        source_record_id=SOURCE_RECORD_ID,
        latest_revision_id=REVISION_ID,
        latest_revision_number=REVISION_NUMBER,
        selected_extraction_id=EXTRACTION_ID,
        selection_status=status,
        selection_reason=(
            SelectionReason.EXTRACTION_COMPLETED_EMPTY
            if empty
            else SelectionReason.EXTRACTION_SELECTED
        ),
        selected_claims=() if empty else selected,
        selection_complete=True,
        has_current_claims=bool(selected) and not empty,
    )
    selection = ClaimSelectionResult(
        vulnerability_id=VULNERABILITY_ID,
        extractor_code=EXTRACTOR_CODE,
        extractor_version=EXTRACTOR_VERSION,
        source_records=(record,),
        selection_complete=True,
        has_current_claims=bool(selected) and not empty,
    )
    expectation = SourceExtractorExpectation(
        source_record_id=SOURCE_RECORD_ID,
        source_code="nvd",
        latest_revision_id=REVISION_ID,
        latest_revision_number=REVISION_NUMBER,
        applicability=ExtractorApplicability.APPLICABLE,
        extractor_code=EXTRACTOR_CODE,
        extractor_version=EXTRACTOR_VERSION,
        semantic_role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )
    return build_selection_coverage(
        vulnerability_id=VULNERABILITY_ID,
        assessment_policy_version=POLICY_VERSION,
        expectations=(expectation,),
        selection_results=(selection,),
    ), selected


def _component() -> InventoryComponentData:
    return InventoryComponentData(
        ref=InventoryComponentRef(90, "nginx", False, 900),
        presence=InventoryPresence.PRESENT,
        identity=InventoryProductIdentity(
            "nginx", package_name="nginx", installation_source="apt"
        ),
    )


def _prepared(coverage, selected, component):
    policy = AssessmentPolicy(
        POLICY_VERSION,
        (
            SourceExtractorRule(
                "nvd",
                EXTRACTOR_CODE,
                EXTRACTOR_VERSION,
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
    return preparer.prepare(
        selection_coverage=coverage,
        components=(component,),
        version_sources={
            (claim.claim_id, component.ref): InventoryVersionSource.UPSTREAM
            for claim in selected
        },
    )


def _build(payload, *, coverage, selected, component=None, revision_id=REVISION_ID):
    component = component or _component()
    return NvdConditionInputBuilder().build(
        payload,
        vulnerability_id=VULNERABILITY_ID,
        source_record_revision_id=revision_id,
        coverage_entry=coverage.entries[0],
        component=component,
        prepared_contexts=_prepared(coverage, selected, component),
    )


def test_builds_nvd_configurations_nodes_and_leaves_with_claim_provenance():
    payload = {
        "configurations": [
            {
                "operator": "AND",
                "negate": False,
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [_match("1"), _match("2")],
                    },
                    {"operator": "AND", "cpeMatch": [_match("3")]},
                ],
            },
            {"operator": "OR", "nodes": [{"operator": "OR", "cpeMatch": [_match("4")]}]},
        ]
    }
    original = deepcopy(payload)
    coverage, selected = _coverage(payload)
    component = _component()

    condition_input = _build(
        payload, coverage=coverage, selected=selected, component=component
    )
    result = ConditionEvaluator().evaluate(condition_input)

    assert payload == original
    assert condition_input.source_record_id == SOURCE_RECORD_ID
    assert condition_input.source_record_revision_id == REVISION_ID
    assert condition_input.extraction_id == EXTRACTION_ID
    assert condition_input.component == component.ref
    assert [config.configuration_index for config in condition_input.configurations] == [0, 1]
    assert [node.node_index for node in condition_input.configurations[0].nodes] == [0, 1]
    assert condition_input.configurations[0].operator.value == "AND"
    assert condition_input.configurations[0].negate.value is False
    assert condition_input.configurations[0].nodes[0].operator.value == "OR"
    assert condition_input.configurations[0].nodes[0].negate.value is False
    assert condition_input.configurations[0].nodes[0].leaves[0].vulnerable.value is True
    assert [leaf.source_locator for leaf in result.leaves] == [
        "/configurations/0/nodes/0/cpeMatch/0",
        "/configurations/0/nodes/0/cpeMatch/1",
        "/configurations/0/nodes/1/cpeMatch/0",
        "/configurations/1/nodes/0/cpeMatch/0",
    ]
    assert [leaf.claim_id for leaf in result.leaves] == [
        claim.claim_id for claim in selected
    ]
    assert all(leaf.mapping_reason == "exact_source_locator" for leaf in result.leaves)
    assert all(leaf.source_record_revision_id == REVISION_ID for leaf in result.leaves)
    assert all(leaf.component_id == component.ref.component_id for leaf in result.leaves)
    assert selected[0].claim.configuration_context["configuration_index"] == 0
    assert selected[0].claim.configuration_context["node_operator"] == "OR"


def test_true_negate_is_preserved_and_condition_evaluator_keeps_it_unknown():
    payload = {
        "configurations": [
            {
                "operator": "OR",
                "negate": True,
                "nodes": [
                    {
                        "operator": "AND",
                        "negate": True,
                        "cpeMatch": [_match()],
                    }
                ],
            }
        ]
    }
    coverage, selected = _coverage(payload)

    condition_input = _build(payload, coverage=coverage, selected=selected)
    result = ConditionEvaluator().evaluate(condition_input)

    config = condition_input.configurations[0]
    node = config.nodes[0]
    assert config.negate.present is True and config.negate.value is True
    assert node.negate.present is True and node.negate.value is True
    assert result.configurations[0].truth.value == "unknown"
    assert result.claim_contexts[0].claim_context_truth.value == "unknown"


def test_missing_payload_claim_is_unknown_without_synthetic_claim():
    payload = _payload(_match("1"), _match("2"))
    extracted = NvdCpeExtractor().extract(payload).claims
    coverage, selected = _coverage(payload, drafts=extracted[:1])

    result = ConditionEvaluator().evaluate(_build(payload, coverage=coverage, selected=selected))

    assert len(result.leaves) == 2  # Both leaves occur in the actual saved payload.
    assert result.leaves[0].claim_id == selected[0].claim_id
    assert result.leaves[1].claim_id is None
    assert result.leaves[1].truth.value == "unknown"
    assert result.leaves[1].mapping_reason == "claim_applicability_missing_for_leaf"
    assert result.claim_contexts[0].leaf_result == result.leaves[0]


def test_claim_absent_from_revision_is_not_given_a_synthetic_leaf():
    payload = _payload(_match("1"))
    extracted = NvdCpeExtractor().extract(payload).claims[0]
    extra_context = dict(extracted.configuration_context)
    extra_context["cpe_match_index"] = 9
    extra = replace(
        extracted,
        source_locator="/configurations/0/nodes/0/cpeMatch/9",
        configuration_context=extra_context,
    )
    coverage, selected = _coverage(payload, drafts=(extra,))

    result = ConditionEvaluator().evaluate(_build(payload, coverage=coverage, selected=selected))

    assert [leaf.source_locator for leaf in result.leaves] == [
        "/configurations/0/nodes/0/cpeMatch/0"
    ]
    assert result.leaves[0].claim_id is None
    assert result.claim_contexts[0].leaf_result is None
    assert result.claim_contexts[0].claim_context_truth.value == "unknown"
    assert result.expression_completeness is ExpressionCompleteness.INCOMPLETE


def test_payload_context_conflict_blocks_locator_only_mapping():
    payload = _payload(_match())
    extracted = NvdCpeExtractor().extract(payload).claims[0]
    conflicting_context = dict(extracted.configuration_context)
    conflicting_context["node_operator"] = "AND"
    conflicting = replace(extracted, configuration_context=conflicting_context)
    coverage, selected = _coverage(payload, drafts=(conflicting,))

    result = ConditionEvaluator().evaluate(_build(payload, coverage=coverage, selected=selected))

    assert result.leaves[0].claim_id == selected[0].claim_id
    assert result.leaves[0].truth.value == "unknown"
    assert result.leaves[0].mapping_reason == "claim_leaf_context_mismatch"
    assert result.claim_contexts[0].claim_context_truth.value == "unknown"


def test_non_object_match_is_unknown_branch_not_synthetic_leaf():
    payload = _payload("malformed-match", _match())
    coverage, selected = _coverage(payload)

    condition_input = _build(payload, coverage=coverage, selected=selected)
    result = ConditionEvaluator().evaluate(condition_input)
    node = condition_input.configurations[0].nodes[0]

    assert [leaf.source_locator for leaf in node.leaves] == [
        "/configurations/0/nodes/0/cpeMatch/1"
    ]
    assert node.cpe_match_count == 2
    assert node.unknown_conditions[0].source_locator == "/configurations/0/nodes/0/cpeMatch/0"
    assert result.expression_completeness is ExpressionCompleteness.INCOMPLETE


def test_completed_empty_selection_and_missing_configurations_remain_unknown():
    payload = {"id": "CVE-TEST"}
    coverage, selected = _coverage(payload, drafts=(), empty=True)

    condition_input = _build(payload, coverage=coverage, selected=selected)
    result = ConditionEvaluator().evaluate(condition_input)

    assert condition_input.configurations == ()
    assert condition_input.applicability_results == ()
    assert condition_input.expression_completeness is ExpressionCompleteness.UNKNOWN
    assert result.expression_completeness is ExpressionCompleteness.UNKNOWN
    assert result.configurations == ()


def test_missing_configurations_array_is_unknown_but_wrong_type_is_typed_error():
    payload = _payload(_match())
    coverage, selected = _coverage(payload)

    missing = _build(
        {"id": "CVE-TEST"},
        coverage=coverage,
        selected=selected,
    )
    assert missing.expression_completeness is ExpressionCompleteness.UNKNOWN
    assert missing.completeness_reasons == ("nvd_configurations_missing",)

    with pytest.raises(ConditionStructureError, match="must be an array"):
        _build(
            {"configurations": {}},
            coverage=coverage,
            selected=selected,
        )


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"configurations": [{"nodes": "bad"}]},
        {"configurations": [{"nodes": [{"operator": None, "cpeMatch": []}]}]},
        {"configurations": [{"nodes": [{"operator": "OR", "children": []}]}]},
    ],
)
def test_structurally_invalid_nvd_tree_raises_typed_condition_error(bad_payload):
    valid = _payload(_match())
    coverage, selected = _coverage(valid)

    with pytest.raises(ConditionStructureError):
        _build(bad_payload, coverage=coverage, selected=selected)


def test_explicit_null_operator_remains_distinct_from_absent_operator():
    payload_absent = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [_match()]}]}]}
    payload_null = {
        "configurations": [
            {
                "operator": None,
                "nodes": [{"operator": "OR", "cpeMatch": [_match()]}],
            }
        ]
    }
    absent_coverage, absent_claims = _coverage(payload_absent)
    null_coverage, null_claims = _coverage(payload_null)

    absent = _build(payload_absent, coverage=absent_coverage, selected=absent_claims)
    explicit_null = _build(payload_null, coverage=null_coverage, selected=null_claims)

    assert absent.configurations[0].operator.present is False
    assert explicit_null.configurations[0].operator.present is True
    assert explicit_null.configurations[0].operator.value is None
    assert explicit_null.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE


def test_payload_revision_id_must_match_coverage_revision():
    payload = _payload(_match())
    coverage, selected = _coverage(payload)
    component = _component()

    with pytest.raises(AssessmentIntegrityError, match="exact Revision"):
        _build(
            payload,
            coverage=coverage,
            selected=selected,
            component=component,
            revision_id=REVISION_ID + 1,
        )

