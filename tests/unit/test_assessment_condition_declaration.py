"""Focused tests for the source-neutral condition-structure declaration.

Covers declaration issuance by AssessmentPolicy, ConditionContextProducer
enforcement (Stop 1), ClaimEvaluationInput provenance binding (Stop 2), the
ClaimEvaluator gate (Stop 3), and NVD tree-path characterization.
"""

import pytest

from security_agent.assessment.assessment_policy import (
    AssessmentPolicy,
    SourceExtractorRule,
)
from security_agent.assessment.claim_evaluation import (
    ApplicabilityTruth,
    ClaimApplicabilityResult,
    ClaimData,
    ClaimDecisionBasis,
    ClaimEvaluationInput,
    ClaimEvaluator,
    ClaimOutcome,
    ClaimVersionEvaluationResult,
    InventoryComponentRef,
    InventoryPresence,
    VersionScopeOutcome,
)
from security_agent.assessment.claim_source_context import ClaimSourceContext
from security_agent.assessment.condition_evaluation import (
    CONDITION_FREE_EXPLANATION,
    CONDITION_FREE_REASON_CODE,
    ClaimConditionContextResult,
    ClaimConditionProvenance,
    ConditionContextProducer,
    ConditionDeclaration,
    ConditionEvaluationInput,
    ConditionEvaluator,
    ConditionLeafResult,
    ConditionStructure,
    ConditionTruth,
    ExpressionCompleteness,
    build_condition_free_context,
)
from security_agent.assessment.exceptions import AssessmentIntegrityError
from security_agent.assessment.product_matching import (
    ProductMatchMethod,
    ProductMatchOutcome,
    ProductMatchReason,
    ProductMatchResult,
)
from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole,
    ExtractorApplicability,
)
from security_agent.assessment.version_comparison import VersionValue
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)

POLICY_VERSION = "cond-decl-test-v1"
NVD_SOURCE = "nvd"
NVD_EXTRACTOR = "nvd-cpe"
NVD_EXTRACTOR_VERSION = "1"
CF_SOURCE = "condfree-feed"
CF_EXTRACTOR = "condfree-extractor"
CF_EXTRACTOR_VERSION = "1"

CLAIM_ID = 100
VULNERABILITY_ID = 1
SOURCE_RECORD_ID = 10
REVISION_ID = 20
EXTRACTION_ID = 30
COMPONENT_REF = InventoryComponentRef(44, "nginx", False, 1)


def _policy():
    return AssessmentPolicy(
        POLICY_VERSION,
        (
            SourceExtractorRule(
                NVD_SOURCE,
                NVD_EXTRACTOR,
                NVD_EXTRACTOR_VERSION,
                ExtractorApplicability.APPLICABLE,
                ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
            ),
            SourceExtractorRule(
                CF_SOURCE,
                CF_EXTRACTOR,
                CF_EXTRACTOR_VERSION,
                ExtractorApplicability.APPLICABLE,
                ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
                ConditionStructure.CONDITION_FREE,
            ),
        ),
    )


def _selected_claim(claim_id=CLAIM_ID, *, vulnerable=True):
    draft = AffectedProductClaimDraft(
        vendor="vendor",
        product="product",
        vulnerable=vulnerable,
        cpe_2_3=None,
        ecosystem=None,
        package_identifier=None,
        version_scheme="test-scheme",
        version_expression=None,
        lower_version=None,
        lower_inclusive=None,
        upper_version=None,
        upper_inclusive=None,
        fixed_versions=None,
        parser_status=ClaimParserStatus.PARSED,
        source_locator="/claims/{}".format(claim_id),
        configuration_context={},
    )
    return SelectedClaim(claim_id, VULNERABILITY_ID, SOURCE_RECORD_ID, REVISION_ID, EXTRACTION_ID, draft)


def _applicability(claim=None, *, truth=ApplicabilityTruth.TRUE):
    selected = claim if claim is not None else _selected_claim()
    if truth is ApplicabilityTruth.TRUE:
        match = ProductMatchResult(
            ProductMatchOutcome.MATCH,
            ProductMatchMethod.EXPLICIT_ALIAS,
            ProductMatchReason.MATCH_EXPLICIT_ALIAS,
            "fixture match",
        )
        version = ClaimVersionEvaluationResult(
            VersionScopeOutcome.WITHIN_SCOPE,
            VersionValue("1", "test-scheme"),
            None,
            (),
            "fixture",
            "fixture",
        )
    else:
        match = None
        version = None
    return ClaimApplicabilityResult(
        claim=ClaimData(selected),
        component=COMPONENT_REF,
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


def _source_context(claim, *, source_code=CF_SOURCE, extractor_code=CF_EXTRACTOR, extractor_version=CF_EXTRACTOR_VERSION):
    return ClaimSourceContext(
        selected_claim=claim,
        source_code=source_code,
        revision_number=1,
        extractor_code=extractor_code,
        extractor_version=extractor_version,
        semantic_role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )


def _provenance(claim_id=CLAIM_ID):
    return ClaimConditionProvenance(
        claim_id=claim_id,
        component_id=COMPONENT_REF.component_id,
        component_type=COMPONENT_REF.component_type,
        is_virtual=COMPONENT_REF.is_virtual,
        vulnerability_id=VULNERABILITY_ID,
        source_record_id=SOURCE_RECORD_ID,
        source_record_revision_id=REVISION_ID,
        extraction_id=EXTRACTION_ID,
    )


# ---------------------------------------------------------------------------
# Enum and policy-rule declaration field
# ---------------------------------------------------------------------------


def test_condition_structure_values():
    assert ConditionStructure.SOURCE_TREE == "source_tree"
    assert ConditionStructure.CONDITION_FREE == "condition_free"


def test_rule_defaults_to_source_tree_and_accepts_explicit_conditional_free():
    default_rule = SourceExtractorRule(
        "s", "e", "1", ExtractorApplicability.APPLICABLE,
        ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )
    assert default_rule.condition_structure is ConditionStructure.SOURCE_TREE
    explicit = SourceExtractorRule(
        "s", "e", "1", ExtractorApplicability.APPLICABLE,
        ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
        ConditionStructure.CONDITION_FREE,
    )
    assert explicit.condition_structure is ConditionStructure.CONDITION_FREE
    with pytest.raises(TypeError, match="condition_structure"):
        SourceExtractorRule(
            "s", "e", "1", ExtractorApplicability.APPLICABLE,
            ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
            "source_tree",
        )


def test_policy_issues_one_declaration_per_rule_bound_to_the_exact_rule():
    policy = _policy()
    for triple, expected in (
        ((NVD_SOURCE, NVD_EXTRACTOR, NVD_EXTRACTOR_VERSION), ConditionStructure.SOURCE_TREE),
        ((CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION), ConditionStructure.CONDITION_FREE),
    ):
        declaration = policy.declaration_for(*triple)
        assert declaration is not None
        assert declaration.rule is policy.rule_for(*triple)
        assert declaration.structure is expected
        assert declaration.key == triple
    assert policy.declaration_for("missing", "pair", "1") is None


def test_policy_duplicate_rules_still_raise():
    rule = SourceExtractorRule(
        "s", "e", "1", ExtractorApplicability.APPLICABLE,
        ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    )
    with pytest.raises(ValueError, match="duplicate"):
        AssessmentPolicy(POLICY_VERSION, (rule, rule))


def test_declaration_rejects_non_rule():
    with pytest.raises(TypeError, match="SourceExtractorRule"):
        ConditionDeclaration(rule="not-a-rule")


# ---------------------------------------------------------------------------
# Factory and provenance
# ---------------------------------------------------------------------------


def test_build_condition_free_context_produces_the_pinned_shape():
    policy = _policy()
    declaration = policy.declaration_for(CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION)
    context = build_condition_free_context(declaration=declaration, provenance=_provenance())
    assert context.structure is ConditionStructure.CONDITION_FREE
    assert context.declaration is declaration
    assert context.leaf_result is None
    assert context.configuration_index is None
    assert context.leaf_truth is ConditionTruth.TRUE
    assert context.configuration_truth is ConditionTruth.TRUE
    assert context.claim_context_truth is ConditionTruth.TRUE
    assert context.completeness is ExpressionCompleteness.COMPLETE
    assert context.reason_code == CONDITION_FREE_REASON_CODE
    assert context.explanation == CONDITION_FREE_EXPLANATION


def test_build_condition_free_context_rejects_source_tree_declaration():
    policy = _policy()
    declaration = policy.declaration_for(NVD_SOURCE, NVD_EXTRACTOR, NVD_EXTRACTOR_VERSION)
    with pytest.raises(ValueError, match="condition-free"):
        build_condition_free_context(declaration=declaration, provenance=_provenance())


def test_build_condition_free_context_rejects_wrong_argument_types():
    policy = _policy()
    declaration = policy.declaration_for(CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION)
    with pytest.raises(TypeError, match="ConditionDeclaration"):
        build_condition_free_context(declaration=ConditionStructure.CONDITION_FREE, provenance=_provenance())
    with pytest.raises(TypeError, match="ClaimConditionProvenance"):
        build_condition_free_context(declaration=declaration, provenance=_provenance().claim_id)


@pytest.mark.parametrize(
    "field,value",
    [
        ("claim_id", 0),
        ("component_id", -1),
        ("vulnerability_id", 0),
        ("source_record_id", 0),
        ("source_record_revision_id", 0),
        ("extraction_id", 0),
    ],
)
def test_provenance_rejects_invalid_identity(field, value):
    with pytest.raises(ValueError):
        ClaimConditionProvenance(**{**_provenance().__dict__, field: value})


def test_provenance_rejects_virtual_flag_mismatch():
    with pytest.raises(ValueError, match="is_virtual"):
        ClaimConditionProvenance(CLAIM_ID, None, "nginx", False, VULNERABILITY_ID, SOURCE_RECORD_ID, REVISION_ID, EXTRACTION_ID)


# ---------------------------------------------------------------------------
# Stop 1: ConditionContextProducer enforcement
# ---------------------------------------------------------------------------


def test_producer_requires_an_assessment_policy():
    with pytest.raises(TypeError, match="AssessmentPolicy"):
        ConditionContextProducer(assessment_policy="not-a-policy")


def test_producer_mints_condition_free_context_for_declared_pair():
    policy = _policy()
    producer = ConditionContextProducer(assessment_policy=policy)
    declaration = policy.declaration_for(CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION)
    context = producer.produce(
        declaration=declaration,
        source_code=CF_SOURCE,
        extractor_code=CF_EXTRACTOR,
        extractor_version=CF_EXTRACTOR_VERSION,
        provenance=_provenance(),
        policy_version=POLICY_VERSION,
    )
    assert context.structure is ConditionStructure.CONDITION_FREE
    assert context.declaration is declaration


def test_producer_refuses_source_tree_rule():
    policy = _policy()
    producer = ConditionContextProducer(assessment_policy=policy)
    declaration = policy.declaration_for(NVD_SOURCE, NVD_EXTRACTOR, NVD_EXTRACTOR_VERSION)
    with pytest.raises(AssessmentIntegrityError, match="SOURCE_TREE"):
        producer.produce(
            declaration=declaration,
            source_code=NVD_SOURCE,
            extractor_code=NVD_EXTRACTOR,
            extractor_version=NVD_EXTRACTOR_VERSION,
            provenance=_provenance(),
            policy_version=POLICY_VERSION,
        )


def test_producer_refuses_undeclared_triple():
    policy = _policy()
    producer = ConditionContextProducer(assessment_policy=policy)
    with pytest.raises(AssessmentIntegrityError, match="undeclared"):
        producer.produce(
            declaration=ConditionDeclaration(policy.declaration_for(CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION).rule),
            source_code="undeclared-source",
            extractor_code=CF_EXTRACTOR,
            extractor_version=CF_EXTRACTOR_VERSION,
            provenance=_provenance(),
            policy_version=POLICY_VERSION,
        )


def test_producer_refuses_declaration_from_another_policy_instance():
    first = _policy()
    second = _policy()
    producer = ConditionContextProducer(assessment_policy=first)
    foreign_declaration = second.declaration_for(CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION)
    assert foreign_declaration.key == first.declaration_for(CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION).key
    with pytest.raises(AssessmentIntegrityError, match="not issued by the exact live"):
        producer.produce(
            declaration=foreign_declaration,
            source_code=CF_SOURCE,
            extractor_code=CF_EXTRACTOR,
            extractor_version=CF_EXTRACTOR_VERSION,
            provenance=_provenance(),
            policy_version=POLICY_VERSION,
        )


def test_producer_refuses_policy_version_mismatch():
    policy = _policy()
    producer = ConditionContextProducer(assessment_policy=policy)
    declaration = policy.declaration_for(CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION)
    with pytest.raises(AssessmentIntegrityError, match="policy version"):
        producer.produce(
            declaration=declaration,
            source_code=CF_SOURCE,
            extractor_code=CF_EXTRACTOR,
            extractor_version=CF_EXTRACTOR_VERSION,
            provenance=_provenance(),
            policy_version="other-policy-version",
        )


# ---------------------------------------------------------------------------
# Stop 2: ClaimConditionContextResult shape and ClaimEvaluationInput binding
# ---------------------------------------------------------------------------


def _tree_context(claim_id=CLAIM_ID, **overrides):
    values = dict(
        claim_id=claim_id,
        component_id=COMPONENT_REF.component_id,
        component_type=COMPONENT_REF.component_type,
        is_virtual=COMPONENT_REF.is_virtual,
        vulnerability_id=VULNERABILITY_ID,
        source_record_id=SOURCE_RECORD_ID,
        source_record_revision_id=REVISION_ID,
        extraction_id=EXTRACTION_ID,
        configuration_index=0,
        leaf_result=ConditionLeafResult(
            0, 0, 0, "/claims/{}".format(claim_id), claim_id,
            VULNERABILITY_ID, SOURCE_RECORD_ID, REVISION_ID, EXTRACTION_ID,
            COMPONENT_REF.component_id, COMPONENT_REF.component_type,
            COMPONENT_REF.is_virtual, ConditionTruth.TRUE, "exact_source_locator",
        ),
        leaf_truth=ConditionTruth.TRUE,
        configuration_truth=ConditionTruth.TRUE,
        claim_context_truth=ConditionTruth.TRUE,
        completeness=ExpressionCompleteness.COMPLETE,
        reason_code="fixture",
        explanation="fixture",
        structure=ConditionStructure.SOURCE_TREE,
    )
    values.update(overrides)
    return ClaimConditionContextResult(**values)


def _condition_free_context(policy=None, claim_id=CLAIM_ID):
    policy = policy or _policy()
    declaration = policy.declaration_for(CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION)
    return build_condition_free_context(declaration=declaration, provenance=_provenance(claim_id))


def test_structure_is_required_on_context():
    with pytest.raises(TypeError):
        ClaimConditionContextResult(
            CLAIM_ID, COMPONENT_REF.component_id, "nginx", False,
            VULNERABILITY_ID, SOURCE_RECORD_ID, REVISION_ID, EXTRACTION_ID,
            None, None, ConditionTruth.TRUE, ConditionTruth.TRUE,
            ConditionTruth.TRUE, ExpressionCompleteness.COMPLETE, "f", "f",
        )


def test_non_enum_structure_is_rejected():
    with pytest.raises(TypeError, match="structure"):
        _tree_context(structure="source_tree")


def test_tree_context_leaf_invariants_unchanged():
    # Leaf missing requires UNKNOWN contextual truth.
    with pytest.raises(ValueError, match="UNKNOWN contextual truth"):
        _tree_context(leaf_result=None, claim_context_truth=ConditionTruth.TRUE)
    # TRUE contextual truth requires a confirmed TRUE leaf.
    unconfirmed = ConditionLeafResult(
        0, 0, 0, "/claims/{}".format(CLAIM_ID), CLAIM_ID,
        VULNERABILITY_ID, SOURCE_RECORD_ID, REVISION_ID, EXTRACTION_ID,
        COMPONENT_REF.component_id, COMPONENT_REF.component_type,
        COMPONENT_REF.is_virtual, ConditionTruth.TRUE, "claim_leaf_context_mismatch",
    )
    with pytest.raises(ValueError, match="confirmed TRUE leaf"):
        _tree_context(leaf_result=unconfirmed)
    # A false configuration cannot contain a positive Claim context.
    with pytest.raises(ValueError, match="false configuration"):
        _tree_context(
            configuration_truth=ConditionTruth.FALSE,
            claim_context_truth=ConditionTruth.UNKNOWN,
        )


def test_condition_free_shape_matrix():
    context = _condition_free_context()
    assert context.structure is ConditionStructure.CONDITION_FREE
    with pytest.raises(ValueError, match="must not contain a leaf"):
        ClaimConditionContextResult(**{**context.__dict__, "leaf_result": _tree_context().leaf_result})
    with pytest.raises(ValueError, match="configuration index"):
        ClaimConditionContextResult(**{**context.__dict__, "configuration_index": 0})
    with pytest.raises(ValueError, match="vacuously TRUE"):
        ClaimConditionContextResult(**{**context.__dict__, "claim_context_truth": ConditionTruth.UNKNOWN})
    with pytest.raises(ValueError, match="must be complete"):
        ClaimConditionContextResult(**{**context.__dict__, "completeness": ExpressionCompleteness.INCOMPLETE})
    with pytest.raises(ValueError, match="condition-free declaration"):
        ClaimConditionContextResult(**{**context.__dict__, "declaration": None})
    policy = _policy()
    tree_declaration = policy.declaration_for(NVD_SOURCE, NVD_EXTRACTOR, NVD_EXTRACTOR_VERSION)
    with pytest.raises(ValueError, match="condition-free declaration"):
        ClaimConditionContextResult(**{**context.__dict__, "declaration": tree_declaration})


def test_tree_context_rejects_declaration():
    policy = _policy()
    declaration = policy.declaration_for(CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION)
    with pytest.raises(ValueError, match="must not carry a declaration"):
        _tree_context(declaration=declaration)


def test_input_requires_source_context():
    applicability = _applicability()
    with pytest.raises(TypeError):
        ClaimEvaluationInput(applicability, _condition_free_context())
    with pytest.raises(TypeError, match="ClaimSourceContext"):
        ClaimEvaluationInput(applicability, _condition_free_context(), "not-a-context")


def test_input_rejects_source_context_for_other_claim():
    applicability = _applicability()
    other = _source_context(_selected_claim(999))
    with pytest.raises(ValueError, match="source_context does not match"):
        ClaimEvaluationInput(applicability, _condition_free_context(), other)


def test_input_rejects_declaration_triple_mismatch():
    applicability = _applicability()
    context = _condition_free_context()
    wrong_triple = _source_context(
        applicability.claim.selected_claim,
        source_code="other-source",
        extractor_code="other-extractor",
        extractor_version="9",
    )
    with pytest.raises(ValueError, match="triple does not match"):
        ClaimEvaluationInput(applicability, context, wrong_triple)


def test_input_accepts_matching_condition_free_binding():
    applicability = _applicability()
    data = ClaimEvaluationInput(applicability, _condition_free_context(), _source_context(applicability.claim.selected_claim))
    assert data.condition_context.structure is ConditionStructure.CONDITION_FREE


# ---------------------------------------------------------------------------
# Stop 3: ClaimEvaluator gate
# ---------------------------------------------------------------------------


def _evaluate_condition_free(claim=None, **input_overrides):
    claim = claim if claim is not None else _selected_claim()
    applicability = _applicability(claim)
    policy = _policy()
    context = ConditionContextProducer(assessment_policy=policy).produce(
        declaration=policy.declaration_for(CF_SOURCE, CF_EXTRACTOR, CF_EXTRACTOR_VERSION),
        source_code=CF_SOURCE,
        extractor_code=CF_EXTRACTOR,
        extractor_version=CF_EXTRACTOR_VERSION,
        provenance=ClaimConditionProvenance(
            claim.claim_id, COMPONENT_REF.component_id, COMPONENT_REF.component_type,
            COMPONENT_REF.is_virtual, VULNERABILITY_ID, SOURCE_RECORD_ID, REVISION_ID,
            EXTRACTION_ID,
        ),
        policy_version=POLICY_VERSION,
    )
    return ClaimEvaluator().evaluate(
        ClaimEvaluationInput(applicability, context, _source_context(claim, **input_overrides))
    )


def test_condition_free_claim_with_true_applicability_is_affected():
    result = _evaluate_condition_free()
    assert result.outcome is ClaimOutcome.AFFECTED
    assert result.decision_basis is ClaimDecisionBasis.SOURCE_APPLICABILITY_ASSERTION
    assert result.reason_code == "product_version_and_conditions_match"


def test_condition_free_claim_with_unspecified_vulnerability_stays_unknown():
    claim = _selected_claim(vulnerable=None)
    result = _evaluate_condition_free(claim)
    assert result.outcome is ClaimOutcome.UNKNOWN
    assert result.reason_code == "claim_vulnerability_unspecified"


def test_condition_free_claim_marked_non_vulnerable_stays_unknown():
    claim = _selected_claim(vulnerable=False)
    result = _evaluate_condition_free(claim)
    assert result.outcome is ClaimOutcome.UNKNOWN
    assert result.reason_code == "claim_is_non_vulnerable_condition"


@pytest.mark.parametrize(
    ("truth", "outcome"),
    [
        (ApplicabilityTruth.FALSE, ClaimOutcome.NOT_APPLICABLE),
        (ApplicabilityTruth.UNKNOWN, ClaimOutcome.UNKNOWN),
        (ApplicabilityTruth.NEEDS_REVIEW, ClaimOutcome.NEEDS_REVIEW),
    ],
)
def test_condition_free_applicability_branches_unchanged(truth, outcome):
    claim = _selected_claim()
    applicability = _applicability(claim, truth=truth)
    context = _condition_free_context()
    result = ClaimEvaluator().evaluate(
        ClaimEvaluationInput(applicability, context, _source_context(claim))
    )
    assert result.outcome is outcome


def test_forged_leaf_less_tree_context_still_hits_leaf_gate():
    # A SOURCE_TREE context without a leaf must never reach AFFECTED, even
    # when applicability is TRUE: the policy declaration is absent.
    applicability = _applicability()
    context = _tree_context(
        leaf_result=None,
        configuration_index=None,
        claim_context_truth=ConditionTruth.UNKNOWN,
    )
    result = ClaimEvaluator().evaluate(
        ClaimEvaluationInput(applicability, context, _source_context(applicability.claim.selected_claim))
    )
    assert result.outcome is ClaimOutcome.UNKNOWN
    assert result.reason_code == "claim_condition_leaf_missing"


def test_nvd_condition_evaluator_contexts_are_source_tree():
    # Characterization: the only production context producer for trees keeps
    # emitting SOURCE_TREE contexts with no declaration.
    applicability = _applicability()
    evaluated = ConditionEvaluator().evaluate(
        ConditionEvaluationInput(
            VULNERABILITY_ID, SOURCE_RECORD_ID, REVISION_ID, EXTRACTION_ID,
            COMPONENT_REF, (), (applicability,), ExpressionCompleteness.COMPLETE,
        )
    )
    assert evaluated.claim_contexts
    assert all(item.structure is ConditionStructure.SOURCE_TREE for item in evaluated.claim_contexts)
    assert all(item.declaration is None for item in evaluated.claim_contexts)