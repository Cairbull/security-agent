from dataclasses import FrozenInstanceError, replace

import pytest

from security_agent.assessment.claim_evaluation import (
    ApplicabilityTruth,
    ClaimApplicabilityResult,
    ClaimData,
    InventoryComponentRef,
    InventoryPresence,
)
from security_agent.assessment.condition_evaluation import (
    ConditionEvaluationInput,
    ConditionEvaluator,
    ConditionStructureError,
    ConditionTruth,
    ConfigurationConditionInput,
    ExpressionCompleteness,
    LeafConditionInput,
    NodeConditionInput,
    SourceFieldValue,
    UnknownConditionInput,
)
from security_agent.assessment.product_matching import (
    ProductMatchMethod,
    ProductMatchOutcome,
    ProductMatchReason,
    ProductMatchResult,
)
from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.version_comparison import VersionValue
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)
from security_agent.assessment.claim_evaluation import (
    ClaimVersionEvaluationResult,
    VersionScopeOutcome,
)


COMPONENT = InventoryComponentRef(55, "nginx", False, 1)


def _field(value=None, *, present=True, valid=True):
    return SourceFieldValue(present, value if present else None, valid)


def _selected(
    claim_id,
    locator,
    *,
    config_index=0,
    node_index=0,
    match_index=0,
    config_operator="OR",
    config_operator_present=True,
    config_negate=False,
    config_negate_present=True,
    node_operator="OR",
    node_operator_present=True,
    node_negate=False,
    node_negate_present=True,
    match_id="match-id",
    match_id_present=True,
    criteria="cpe:2.3:a:vendor:product:1:*:*:*:*:*:*:*",
    vulnerable=True,
    parser_status=ClaimParserStatus.PARSED,
    context_overrides=None,
):
    context = {
        "configuration_index": config_index,
        "node_index": node_index,
        "cpe_match_index": match_index,
    }
    if node_operator_present:
        context["node_operator"] = node_operator
    if config_operator_present:
        context["configuration_operator"] = config_operator
    if config_negate_present:
        context["configuration_negate"] = config_negate
    if node_negate_present:
        context["node_negate"] = node_negate
    if match_id_present:
        context["match_criteria_id"] = match_id
    if context_overrides:
        for key, value in context_overrides.items():
            if value is ...:
                context.pop(key, None)
            else:
                context[key] = value
    draft = AffectedProductClaimDraft(
        "vendor", "product", vulnerable, criteria, None, None,
        "cpe-2.3", "1", None, None, None, None, None,
        parser_status, locator, context,
    )
    selected = SelectedClaim(claim_id, 1, 10, 20, 30, draft)
    return ClaimApplicabilityResult(
        ClaimData(selected), COMPONENT, 10, 20, 30, locator,
        ProductMatchResult(
            ProductMatchOutcome.MATCH,
            ProductMatchMethod.EXPLICIT_ALIAS,
            ProductMatchReason.MATCH_EXPLICIT_ALIAS,
            "Fixture identity match.",
        ),
        ClaimVersionEvaluationResult(
            VersionScopeOutcome.WITHIN_SCOPE, VersionValue("1", "test"), None, (),
            "test_scope", "Fixture applicability.",
        ),
        ApplicabilityTruth.TRUE, "test_applicable", "Fixture applicability.",
        InventoryPresence.PRESENT,
    )


def _leaf(index, *, config=0, node=0, criteria="cpe:2.3:a:vendor:product:1:*:*:*:*:*:*:*", match_id="match-id", vulnerable=True, vulnerable_present=True):
    locator = "/configurations/{}/nodes/{}/cpeMatch/{}".format(config, node, index)
    return LeafConditionInput(
        index,
        locator,
        _field(criteria),
        _field(match_id, present=match_id is not ...),
        _field(vulnerable, present=vulnerable_present, valid=vulnerable_present and type(vulnerable) is bool),
    )


def _config(leaves, *, index=0, operator="OR", operator_present=True, operator_valid=True, negate=False, negate_present=True, negate_valid=True, node_operator="OR", node_negate=False, node_negate_present=True, node_negate_valid=True, node_index=0):
    node = NodeConditionInput(
        node_index,
        _field(node_operator, present=node_operator is not ...),
        tuple(leaves),
        _field(node_negate, present=node_negate_present, valid=node_negate_valid),
        cpe_match_count=max((leaf.cpe_match_index for leaf in leaves), default=-1) + 1,
    )
    return ConfigurationConditionInput(
        index,
        (node,),
        _field(operator, present=operator_present, valid=operator_valid),
        _field(negate, present=negate_present, valid=negate_valid),
    )


def _input(applicability, configs, *, completeness=ExpressionCompleteness.COMPLETE):
    return ConditionEvaluationInput(
        1, 10, 20, 30, COMPONENT, tuple(configs), tuple(applicability), completeness
    )


def test_or_result_preserves_each_leaf_claim_and_component_link():
    a = _selected(101, "/configurations/0/nodes/0/cpeMatch/0", match_index=0)
    b = _selected(
        102, "/configurations/0/nodes/0/cpeMatch/1", match_index=1,
        criteria="cpe:2.3:a:vendor:product:2:*:*:*:*:*:*:*",
    )
    leaves = (
        _leaf(0),
        _leaf(1, criteria="cpe:2.3:a:vendor:product:2:*:*:*:*:*:*:*"),
    )
    result = ConditionEvaluator().evaluate(
        _input((a, b), (_config(leaves),))
    )

    assert [(item.claim_id, item.truth) for item in result.leaves] == [
        (101, ConditionTruth.TRUE), (102, ConditionTruth.TRUE)
    ]
    assert all(item.component_id == 55 and item.component_type == "nginx" for item in result.leaves)
    assert result.configurations[0].truth is ConditionTruth.TRUE


def test_configurations_have_independent_results():
    first = _selected(101, "/configurations/0/nodes/0/cpeMatch/0")
    second = _selected(102, "/configurations/1/nodes/0/cpeMatch/0", config_index=1)
    leaf0 = _leaf(0)
    leaf1 = _leaf(0, config=1)
    result = ConditionEvaluator().evaluate(
        _input((first, second), (_config((leaf0,), index=0), _config((leaf1,), index=1)))
    )
    assert [config.truth for config in result.configurations] == [ConditionTruth.TRUE, ConditionTruth.TRUE]
    assert [leaf.claim_id for leaf in result.leaves] == [101, 102]


def test_missing_applicability_for_revision_leaf_is_unknown_and_incomplete():
    result = ConditionEvaluator().evaluate(
        _input((), (_config((_leaf(0),)),))
    )
    assert result.leaves[0].claim_id is None
    assert result.leaves[0].truth is ConditionTruth.UNKNOWN
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.diagnostics[0].startswith("claim_applicability_missing_for_leaf")


def _unmatched_tree_case(
    *,
    saved_config_operator="OR",
    saved_config_operator_present=True,
    saved_config_negate=False,
    saved_config_negate_present=True,
    saved_node_operator="OR",
    saved_node_negate=False,
    saved_node_negate_present=True,
    source_config_operator="OR",
    source_config_operator_present=True,
    source_config_negate=False,
    source_config_negate_present=True,
    source_node_operator="OR",
    source_node_negate=False,
    source_node_negate_present=True,
    claim_node_index=1,
    claim_match_index=0,
    locator=None,
    context_overrides=None,
    saved_node_operator_present=True,
    cpe_match_count=1,
):
    claim_a = _selected(101, "/configurations/0/nodes/0/cpeMatch/0", match_index=0)
    claim_b_locator = locator or "/configurations/0/nodes/{}/cpeMatch/{}".format(
        claim_node_index, claim_match_index
    )
    claim_b = _selected(
        102,
        claim_b_locator,
        config_index=0,
        node_index=claim_node_index,
        match_index=claim_match_index,
        config_operator=saved_config_operator,
        config_operator_present=saved_config_operator_present,
        config_negate=saved_config_negate,
        config_negate_present=saved_config_negate_present,
        node_operator=saved_node_operator,
        node_operator_present=saved_node_operator_present,
        node_negate=saved_node_negate,
        node_negate_present=saved_node_negate_present,
        context_overrides=context_overrides,
    )
    config_operator_field = _field(
        source_config_operator,
        present=source_config_operator_present,
        valid=source_config_operator is not None,
    )
    node0 = NodeConditionInput(
        0, _field("OR"), (_leaf(0),), _field(False), cpe_match_count=1
    )
    node1 = NodeConditionInput(
        1, _field(source_node_operator), (), _field(source_node_negate, present=source_node_negate_present),
        cpe_match_count=cpe_match_count,
    )
    config = ConfigurationConditionInput(
        0, (node0, node1), config_operator_field,
        _field(source_config_negate, present=source_config_negate_present),
    )
    result = ConditionEvaluator().evaluate(_input((claim_a, claim_b), (config,)))
    return result


def test_unmatched_claim_is_localized_only_when_full_logical_context_matches():
    result = _unmatched_tree_case()
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[1].reason_code == "unmatched_claim_localized_unknown"
    assert result.claim_contexts[1].claim_context_truth is ConditionTruth.UNKNOWN


def test_localized_unmatched_claim_does_not_block_another_configuration():
    claim_a = _selected(101, "/configurations/0/nodes/0/cpeMatch/0", match_index=0)
    claim_b = _selected(102, "/configurations/0/nodes/1/cpeMatch/0", node_index=1)
    claim_c = _selected(103, "/configurations/1/nodes/0/cpeMatch/0", config_index=1)
    config0_node0 = NodeConditionInput(0, _field("OR"), (_leaf(0),), _field(False), cpe_match_count=1)
    config0_node1 = NodeConditionInput(1, _field("OR"), (), _field(False), cpe_match_count=1)
    config0 = ConfigurationConditionInput(0, (config0_node0, config0_node1), _field("OR"), _field(False))
    config1 = _config((_leaf(0, config=1),), index=1)

    result = ConditionEvaluator().evaluate(_input((claim_a, claim_b, claim_c), (config0, config1)))

    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.TRUE
    assert result.configurations[1].completeness is ExpressionCompleteness.COMPLETE
    assert result.claim_contexts[2].claim_context_truth is ConditionTruth.TRUE


@pytest.mark.parametrize(
    ("saved", "source"),
    (
        ({"saved_node_operator": "AND"}, {"source_node_operator": "OR"}),
        ({"saved_config_operator": "AND"}, {"source_config_operator": "OR"}),
        ({"saved_config_negate": True}, {"source_config_negate": False}),
        ({"saved_node_negate": True}, {"source_node_negate": False}),
    ),
)
def test_unmatched_logical_context_contradiction_expands_to_configuration(saved, source):
    result = _unmatched_tree_case(**saved, **source)
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert result.claim_contexts[0].reason_code == "configuration_completeness_unlocalized"


def test_unmatched_claim_locator_and_saved_coordinates_must_agree():
    result = _unmatched_tree_case(
        locator="/configurations/0/nodes/1/cpeMatch/1",
        context_overrides={"cpe_match_index": 0},
        claim_match_index=1,
        cpe_match_count=2,
    )
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN


def test_unmatched_claim_configuration_locator_and_context_must_agree():
    result = _unmatched_tree_case(
        locator="/configurations/1/nodes/1/cpeMatch/0",
        claim_node_index=1,
        context_overrides={"configuration_index": 0},
    )
    assert result.expression_completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert result.claim_contexts[1].claim_context_truth is ConditionTruth.UNKNOWN


@pytest.mark.parametrize(
    "locator",
    (
        "/configurations/00/nodes/1/cpeMatch/0",
        "/configurations/0/nodes/1/cpeMatch/00",
        "/configurations/0/nodes/01/cpeMatch/0",
    ),
)
def test_unmatched_locator_must_use_canonical_source_coordinates(locator):
    result = _unmatched_tree_case(locator=locator)
    assert result.expression_completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert result.claim_contexts[1].claim_context_truth is ConditionTruth.UNKNOWN


def test_unmatched_claim_with_unknown_configuration_expands_to_expression_scope():
    claim_a = _selected(101, "/configurations/0/nodes/0/cpeMatch/0", match_index=0)
    claim_b = _selected(
        102,
        "/configurations/8/nodes/1/cpeMatch/0",
        config_index=8,
        node_index=1,
        config_operator="OR",
    )
    config0 = _config((_leaf(0),), index=0)
    config1 = _config((_leaf(0, config=1),), index=1)

    result = ConditionEvaluator().evaluate(_input((claim_a, claim_b), (config0, config1)))

    assert result.expression_completeness is ExpressionCompleteness.INCOMPLETE
    assert all(item.completeness is ExpressionCompleteness.INCOMPLETE for item in result.configurations)
    assert all(item.claim_context_truth is ConditionTruth.UNKNOWN for item in result.claim_contexts)


@pytest.mark.parametrize(
    ("saved_present", "saved_value", "expected_localized"),
    ((False, None, False), (True, None, False), (True, "OR", True)),
)
def test_node_operator_context_must_match_required_revision_value(
    saved_present, saved_value, expected_localized
):
    claim_a = _selected(
        101, "/configurations/0/nodes/0/cpeMatch/0", match_index=0,
        config_operator="OR",
    )
    claim_b = _selected(
        102, "/configurations/0/nodes/1/cpeMatch/0", node_index=1,
        node_operator=saved_value, node_operator_present=saved_present,
    )
    config = ConfigurationConditionInput(
        0,
        (
            NodeConditionInput(0, _field("OR"), (_leaf(0),), _field(False), cpe_match_count=1),
            NodeConditionInput(
                1, _field("OR"),
                (), _field(False), cpe_match_count=1,
            ),
        ),
        _field("OR"), _field(False),
    )

    result = ConditionEvaluator().evaluate(_input((claim_a, claim_b), (config,)))

    assert result.claim_contexts[0].claim_context_truth is (
        ConditionTruth.TRUE if expected_localized else ConditionTruth.UNKNOWN
    )
    assert result.claim_contexts[1].claim_context_truth is ConditionTruth.UNKNOWN
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE


@pytest.mark.parametrize(
    ("saved", "source"),
    (
        ({"saved_config_negate": False, "saved_config_negate_present": True}, {"source_config_negate": False, "source_config_negate_present": False}),
        ({"saved_config_negate": False, "saved_config_negate_present": False}, {"source_config_negate": None, "source_config_negate_present": True}),
        ({"saved_node_negate": False, "saved_node_negate_present": True}, {"source_node_negate": False, "source_node_negate_present": False}),
        ({"saved_node_negate": False, "saved_node_negate_present": False}, {"source_node_negate": None, "source_node_negate_present": True}),
    ),
)
def test_optional_negate_absence_and_null_are_not_conflated(saved, source):
    result = _unmatched_tree_case(**saved, **source)
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN


def test_absent_optional_negates_match_absent_saved_keys():
    result = _unmatched_tree_case(
        saved_config_negate_present=False,
        saved_node_negate_present=False,
        source_config_negate_present=False,
        source_node_negate_present=False,
    )
    assert result.claim_contexts[1].reason_code == "unmatched_claim_localized_unknown"
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE


def _one_node_unmatched_operator_case(*, source_operator, source_present, saved_operator, saved_present=True):
    claim_a = _selected(
        101, "/configurations/0/nodes/0/cpeMatch/0", match_index=0,
        config_operator=source_operator, config_operator_present=source_present,
    )
    claim_b = _selected(
        102, "/configurations/0/nodes/0/cpeMatch/1", config_index=0,
        node_index=0, match_index=1, config_operator=saved_operator,
        config_operator_present=saved_present,
    )
    node = NodeConditionInput(
        0, _field("OR"), (_leaf(0),), _field(False), cpe_match_count=2
    )
    config = ConfigurationConditionInput(
        0, (node,), _field(source_operator, present=source_present, valid=source_operator is not None),
        _field(False),
    )
    return ConditionEvaluator().evaluate(_input((claim_a, claim_b), (config,)))


def test_optional_operator_absence_matches_only_absent_saved_key():
    result = _one_node_unmatched_operator_case(
        source_operator=None, source_present=False, saved_operator=None, saved_present=False
    )
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.TRUE
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE


@pytest.mark.parametrize(
    ("source_operator", "source_present", "saved_operator", "saved_present"),
    (
        (None, False, None, True),
        (None, True, None, True),
        ("OR", True, None, False),
    ),
)
def test_optional_operator_absence_null_and_value_mismatch_expand_scope(
    source_operator, source_present, saved_operator, saved_present
):
    result = _one_node_unmatched_operator_case(
        source_operator=source_operator,
        source_present=source_present,
        saved_operator=saved_operator,
        saved_present=saved_present,
    )
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE


@pytest.mark.parametrize(
    ("saved_node_operator_present", "context_overrides"),
    ((False, None), (True, {"node_operator": None})),
)
def test_unmatched_required_operator_context_absence_or_null_is_not_accepted(
    saved_node_operator_present, context_overrides
):
    result = _unmatched_tree_case(
        saved_node_operator_present=saved_node_operator_present,
        context_overrides=context_overrides,
    )
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN


@pytest.mark.parametrize("index", (1, 9))
def test_unmatched_cpe_match_index_must_exist_in_revision_array(index):
    result = _unmatched_tree_case(
        claim_match_index=index,
        cpe_match_count=1,
    )
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN


def test_unmatched_claim_is_not_localized_without_source_array_count():
    result = _unmatched_tree_case(cpe_match_count=None)
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN


@pytest.mark.parametrize("context_value", (..., None))
def test_missing_or_null_cpe_match_index_cannot_confirm_localization(context_value):
    result = _unmatched_tree_case(
        context_overrides={"cpe_match_index": context_value},
    )
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN


def test_claim_applicability_from_another_component_is_rejected():
    selected = _selected(101, "/configurations/0/nodes/0/cpeMatch/0")
    other_ref = InventoryComponentRef(56, "nginx", False, 1)
    result = ClaimApplicabilityResult(
        selected.claim, other_ref, 10, 20, 30, selected.source_locator,
        selected.product_match, selected.version_evaluation, selected.truth,
        selected.reason_code, selected.explanation, InventoryPresence.PRESENT,
    )
    with pytest.raises(ValueError, match="provenance/component"):
        _input((result,), (_config((_leaf(0),)),))


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("source_record_id", 11),
        ("source_record_revision_id", 21),
        ("extraction_id", 31),
        ("vulnerability_id", 2),
    ),
)
def test_claim_from_other_provenance_is_rejected_before_condition_mapping(field, value):
    original = _selected(101, "/configurations/0/nodes/0/cpeMatch/0")
    selected = replace(original.claim.selected_claim, **{field: value})
    result_fields = {}
    if field == "source_record_id":
        result_fields[field] = value
    elif field == "source_record_revision_id":
        result_fields[field] = value
    elif field == "extraction_id":
        result_fields[field] = value
    result = replace(original, claim=ClaimData(selected), **result_fields)
    with pytest.raises(ValueError, match="provenance/component"):
        _input((result,), (_config((_leaf(0),)),))


@pytest.mark.parametrize(
    ("field", "source_value", "claim_context_value"),
    (
        ("configuration_operator", "AND", "OR"),
        ("configuration_negate", True, False),
        ("node_operator", "AND", "OR"),
        ("node_negate", True, False),
        ("match_criteria_id", "other-id", "match-id"),
        ("criteria", "cpe:2.3:a:other:product:1:*:*:*:*:*:*:*", "cpe:2.3:a:vendor:product:1:*:*:*:*:*:*:*"),
    ),
)
def test_logical_context_value_mismatch_makes_leaf_unknown(field, source_value, claim_context_value):
    field_map = {
        "configuration_operator": "config_operator",
        "configuration_negate": "config_negate",
        "node_negate": "node_negate",
        "node_operator": "node_operator",
        "match_criteria_id": "match_id",
        "criteria": "criteria",
    }
    kwargs = {field_map[field]: claim_context_value}
    claim = _selected(101, "/configurations/0/nodes/0/cpeMatch/0", **kwargs)
    leaf = _leaf(0)
    if field == "configuration_operator":
        config = _config((leaf,), operator=source_value)
    elif field == "configuration_negate":
        config = _config((leaf,), negate=source_value)
    elif field == "node_negate":
        config = _config((leaf,), node_negate=source_value)
    elif field == "node_operator":
        config = _config((leaf,), node_operator=source_value)
    else:
        if field == "criteria":
            leaf = _leaf(0, criteria=source_value)
        else:
            leaf = _leaf(0, match_id=source_value)
        config = _config((leaf,))
    result = ConditionEvaluator().evaluate(_input((claim,), (config,)))
    assert result.leaves[0].truth is ConditionTruth.UNKNOWN
    assert result.leaves[0].mapping_reason == "claim_leaf_context_mismatch"
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN
    assert result.claim_contexts[0].reason_code == "claim_mapping_conflicting_context"
    assert "claim_mapping_conflicting_context:{}".format(claim.source_locator) in result.diagnostics


@pytest.mark.parametrize(
    ("key", "value"),
    (
        ("configuration_index", 1),
        ("node_index", 1),
        ("cpe_match_index", 1),
        ("node_operator", None),
    ),
)
def test_existing_locator_with_coordinate_or_required_context_conflict_is_not_matched(key, value):
    claim = _selected(
        101,
        "/configurations/0/nodes/0/cpeMatch/0",
        context_overrides={key: value},
    )
    result = ConditionEvaluator().evaluate(_input((claim,), (_config((_leaf(0),)),)))
    assert result.leaves[0].mapping_reason == "claim_leaf_context_mismatch"
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN


def test_existing_locator_without_source_cpe_match_count_is_not_matched():
    claim = _selected(101, "/configurations/0/nodes/0/cpeMatch/0")
    node = NodeConditionInput(0, _field("OR"), (_leaf(0),), _field(False))
    config = ConfigurationConditionInput(0, (node,), _field("OR"), _field(False))
    result = ConditionEvaluator().evaluate(_input((claim,), (config,)))
    assert result.leaves[0].mapping_reason == "claim_leaf_context_mismatch"
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.UNKNOWN


def test_existing_locator_context_conflict_does_not_block_independent_configuration():
    claim_a = _selected(101, "/configurations/0/nodes/0/cpeMatch/0", match_index=0)
    claim_b = _selected(
        102,
        "/configurations/0/nodes/0/cpeMatch/1",
        match_index=1,
        node_operator="AND",
        criteria="cpe:2.3:a:vendor:product:2:*:*:*:*:*:*:*",
    )
    claim_c = _selected(103, "/configurations/1/nodes/0/cpeMatch/0", config_index=1)
    config0 = ConfigurationConditionInput(
        0,
        (NodeConditionInput(
            0, _field("OR"), (_leaf(0), _leaf(1, criteria="cpe:2.3:a:vendor:product:2:*:*:*:*:*:*:*"),),
            _field(False), cpe_match_count=2,
        ),),
        _field("OR"), _field(False),
    )
    config1 = _config((_leaf(0, config=1),), index=1)

    result = ConditionEvaluator().evaluate(_input((claim_a, claim_b, claim_c), (config0, config1)))

    assert [item.completeness for item in result.configurations] == [
        ExpressionCompleteness.INCOMPLETE, ExpressionCompleteness.COMPLETE
    ]
    assert [item.claim_context_truth for item in result.claim_contexts] == [
        ConditionTruth.UNKNOWN, ConditionTruth.UNKNOWN, ConditionTruth.TRUE
    ]


def test_locator_and_configuration_index_conflict_expands_to_expression_scope():
    claim_a = _selected(101, "/configurations/0/nodes/0/cpeMatch/0")
    claim_b = _selected(102, "/configurations/1/nodes/0/cpeMatch/0", config_index=1)
    conflicting = _selected(
        103,
        "/configurations/0/nodes/0/cpeMatch/0",
        config_index=1,
    )
    config0 = _config((_leaf(0),), index=0)
    config1 = _config((_leaf(0, config=1),), index=1)

    result = ConditionEvaluator().evaluate(_input((claim_a, claim_b, conflicting), (config0, config1)))

    assert result.expression_completeness is ExpressionCompleteness.INCOMPLETE
    assert all(item.completeness is ExpressionCompleteness.INCOMPLETE for item in result.configurations)
    assert all(item.claim_context_truth is ConditionTruth.UNKNOWN for item in result.claim_contexts)
    assert result.claim_contexts[2].reason_code == "claim_mapping_conflicting_context"


@pytest.mark.parametrize(
    ("context_kwargs", "field_kwargs"),
    (
        ({"config_operator_present": False}, {"operator": None, "operator_present": True}),
        ({"config_negate_present": False}, {"negate": None, "negate_present": True}),
        ({"node_negate_present": False}, {"node_negate": None, "node_negate_present": True}),
        ({"match_id_present": False}, {"match_id": None}),
    ),
)
def test_explicit_null_does_not_match_absent_logical_field(context_kwargs, field_kwargs):
    claim = _selected(101, "/configurations/0/nodes/0/cpeMatch/0", **context_kwargs)
    leaf = _leaf(0, match_id=field_kwargs.get("match_id", "match-id"))
    config_kwargs = {}
    node_kwargs = {}
    if "operator" in field_kwargs:
        config_kwargs.update(operator=None, operator_present=True, operator_valid=False)
    if "negate" in field_kwargs:
        config_kwargs.update(negate=None, negate_present=True, negate_valid=False)
    if "node_negate" in field_kwargs:
        node_kwargs.update(node_negate=None, node_negate_present=True, node_negate_valid=False)
    config = _config((leaf,), **config_kwargs, **node_kwargs)
    result = ConditionEvaluator().evaluate(_input((claim,), (config,)))
    assert result.leaves[0].truth is ConditionTruth.UNKNOWN
    assert result.leaves[0].mapping_reason == "claim_leaf_context_mismatch"


@pytest.mark.parametrize(
    ("source_value", "present", "valid", "claim_vulnerable", "parser_status"),
    (
        (False, True, True, False, ClaimParserStatus.PARSED),
        (None, True, False, None, ClaimParserStatus.INCOMPLETE),
        (None, False, True, None, ClaimParserStatus.INCOMPLETE),
        ("true", True, False, None, ClaimParserStatus.INCOMPLETE),
    ),
)
def test_vulnerable_field_source_state_must_match_claim_and_be_parseable(
    source_value, present, valid, claim_vulnerable, parser_status
):
    claim = _selected(
        101,
        "/configurations/0/nodes/0/cpeMatch/0",
        vulnerable=claim_vulnerable,
        parser_status=parser_status,
    )
    leaf = LeafConditionInput(
        0,
        claim.source_locator,
        _field("cpe:2.3:a:vendor:product:1:*:*:*:*:*:*:*"),
        _field("match-id"),
        _field(source_value, present=present, valid=valid),
    )
    result = ConditionEvaluator().evaluate(_input((claim,), (_config((leaf,)),)))
    expected = ConditionTruth.TRUE if type(source_value) is bool else ConditionTruth.UNKNOWN
    assert result.leaves[0].truth is expected


def test_vulnerable_true_false_mismatch_with_claim_is_unknown():
    claim = _selected(
        101,
        "/configurations/0/nodes/0/cpeMatch/0",
        vulnerable=True,
    )
    leaf = _leaf(0, vulnerable=False)
    result = ConditionEvaluator().evaluate(_input((claim,), (_config((leaf,)),)))
    assert result.leaves[0].truth is ConditionTruth.UNKNOWN
    assert result.leaves[0].mapping_reason == "claim_leaf_context_mismatch"


@pytest.mark.parametrize("completeness", (ExpressionCompleteness.INCOMPLETE, ExpressionCompleteness.UNKNOWN))
def test_expression_completeness_is_preserved_for_each_configuration(completeness):
    claim = _selected(101, "/configurations/0/nodes/0/cpeMatch/0")
    result = ConditionEvaluator().evaluate(
        _input((claim,), (_config((_leaf(0),)),), completeness=completeness)
    )
    assert result.expression_completeness is completeness
    assert result.configurations[0].completeness is completeness


def test_missing_required_node_operator_is_structural_error():
    node = NodeConditionInput(0, SourceFieldValue.absent(), (_leaf(0),), SourceFieldValue.absent())
    config = ConfigurationConditionInput(0, (node,), SourceFieldValue.absent(), SourceFieldValue.absent())
    with pytest.raises(ConditionStructureError, match="node.operator"):
        ConditionEvaluator().evaluate(_input((), (config,)))


def test_null_required_node_operator_is_structural_error():
    node = NodeConditionInput(0, _field(None), (_leaf(0),), SourceFieldValue.absent())
    config = ConfigurationConditionInput(0, (node,), SourceFieldValue.absent(), SourceFieldValue.absent())
    with pytest.raises(ConditionStructureError, match="node.operator"):
        ConditionEvaluator().evaluate(_input((), (config,)))


def test_configuration_null_operator_is_not_treated_as_absent():
    claim = _selected(101, "/configurations/0/nodes/0/cpeMatch/0", config_operator=None)
    config = _config((_leaf(0),), operator=None, operator_present=True, operator_valid=False)
    result = ConditionEvaluator().evaluate(_input((claim,), (config,)))
    assert result.configurations[0].truth is ConditionTruth.UNKNOWN
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE


def test_missing_configuration_operator_with_one_node_is_valid():
    claim = _selected(
        101,
        "/configurations/0/nodes/0/cpeMatch/0",
        config_operator_present=False,
    )
    config = _config((_leaf(0),), operator_present=False)
    result = ConditionEvaluator().evaluate(_input((claim,), (config,)))
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.configurations[0].completeness is ExpressionCompleteness.COMPLETE


def test_missing_configuration_operator_with_multiple_nodes_is_unknown_and_incomplete():
    claim0 = _selected(
        101,
        "/configurations/0/nodes/0/cpeMatch/0",
        config_operator_present=False,
    )
    claim1 = _selected(
        102,
        "/configurations/0/nodes/1/cpeMatch/0",
        node_index=1,
        node_operator="AND",
        config_operator_present=False,
    )
    node0 = NodeConditionInput(0, _field("OR"), (_leaf(0),), _field(False), cpe_match_count=1)
    node1 = NodeConditionInput(1, _field("AND"), (_leaf(0, node=1),), _field(False), cpe_match_count=1)
    config = ConfigurationConditionInput(
        0, (node0, node1), SourceFieldValue.absent(), _field(False)
    )
    result = ConditionEvaluator().evaluate(_input((claim0, claim1), (config,)))
    assert result.configurations[0].truth is ConditionTruth.UNKNOWN
    assert result.configurations[0].completeness is ExpressionCompleteness.INCOMPLETE


def test_result_and_collections_are_immutable():
    claim = _selected(101, "/configurations/0/nodes/0/cpeMatch/0")
    result = ConditionEvaluator().evaluate(_input((claim,), (_config((_leaf(0),)),)))
    with pytest.raises(FrozenInstanceError):
        result.leaves = ()
    with pytest.raises((AttributeError, TypeError)):
        result.leaves[0].truth = ConditionTruth.FALSE
    assert isinstance(result.leaves, tuple)
    assert isinstance(result.configurations[0].leaves, tuple)
    assert isinstance(result.claim_contexts, tuple)
    with pytest.raises(FrozenInstanceError):
        result.claim_contexts[0].claim_context_truth = ConditionTruth.FALSE


def test_context_result_is_emitted_per_claim_and_keeps_component_and_provenance():
    claim = _selected(101, "/configurations/0/nodes/0/cpeMatch/0")
    result = ConditionEvaluator().evaluate(_input((claim,), (_config((_leaf(0),)),)))
    context, = result.claim_contexts
    assert context.claim_id == 101
    assert context.component_id == 55
    assert context.component_type == "nginx"
    assert context.is_virtual is False
    assert context.vulnerability_id == 1
    assert context.source_record_id == 10
    assert context.source_record_revision_id == 20
    assert context.extraction_id == 30
    assert context.configuration_index == 0
    assert context.leaf_result is result.leaves[0]
    assert context.claim_context_truth is ConditionTruth.TRUE


def test_unmapped_claim_gets_unknown_context_instead_of_borrowing_sibling_leaf():
    first = _selected(101, "/configurations/0/nodes/0/cpeMatch/0")
    second = _selected(102, "/configurations/0/nodes/0/cpeMatch/0")
    result = ConditionEvaluator().evaluate(_input((first, second), (_config((_leaf(0),)),)))
    assert [item.claim_id for item in result.claim_contexts] == [101, 102]
    assert all(item.claim_context_truth is ConditionTruth.UNKNOWN for item in result.claim_contexts)
    assert all(item.leaf_result is None for item in result.claim_contexts)


def test_explicit_unresolved_condition_has_no_claim_identifier():
    claim = _selected(101, "/configurations/0/nodes/0/cpeMatch/0")
    node = NodeConditionInput(
        0, _field("OR"), (_leaf(0),), _field(False),
        unknown_conditions=(UnknownConditionInput("/configurations/0/nodes/0/cpeMatch/1", "unresolved_branch"),),
        cpe_match_count=2,
    )
    config = ConfigurationConditionInput(0, (node,), _field("OR"), _field(False))
    result = ConditionEvaluator().evaluate(_input((claim,), (config,)))
    assert result.configurations[0].truth is ConditionTruth.TRUE
    assert result.claim_contexts[0].claim_context_truth is ConditionTruth.TRUE
