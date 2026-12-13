"""Evaluate saved NVD logical trees from prior Claim/component applicability results."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum

from security_agent.assessment.claim_evaluation import (
    ApplicabilityTruth,
    ClaimApplicabilityResult,
    InventoryComponentRef,
)
from security_agent.assessment.dto import FrozenJSONValue, freeze_json
from security_agent.vulnerability.affected_product_drafts import ClaimParserStatus


class ConditionTruth(StrEnum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"
    NEEDS_REVIEW = "needs_review"


class ExpressionCompleteness(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    UNKNOWN = "unknown"


class ConditionStructure(StrEnum):
    """How an exact source/extractor pair carries configuration conditions.

    ``SOURCE_TREE`` is the strict default: condition evaluation runs through
    a leaf-based configuration tree produced by the source-specific condition
    input builder (NVD today). ``CONDITION_FREE`` is reachable only through an
    explicit AssessmentPolicy declaration issued by the exact policy instance.
    """

    SOURCE_TREE = "source_tree"
    CONDITION_FREE = "condition_free"


class LogicalOperator(StrEnum):
    AND = "AND"
    OR = "OR"


class _ClaimMappingStatus(StrEnum):
    MATCHED = "matched"
    UNMATCHED = "unmatched"
    CONFLICTING_CONTEXT = "conflicting_context"
    UNLOCATABLE = "unlocatable"


@dataclass(frozen=True)
class SourceFieldValue:
    """Preserves JSON field absence separately from an explicitly supplied null."""

    present: bool
    value: FrozenJSONValue
    valid: bool

    def __post_init__(self) -> None:
        if type(self.present) is not bool or type(self.valid) is not bool:
            raise TypeError("present and valid must be bools.")
        frozen = freeze_json(self.value)
        if not self.present and frozen is not None:
            raise ValueError("An absent source field must have value None.")
        object.__setattr__(self, "value", frozen)

    @classmethod
    def absent(cls) -> SourceFieldValue:
        return cls(False, None, True)

    @classmethod
    def from_json(cls, value: object, *, present: bool = True) -> SourceFieldValue:
        valid = (
            (value is None)
            or type(value) in (str, bool, int, float)
            or isinstance(value, (list, tuple, dict))
        )
        return cls(present, value if present else None, valid)


@dataclass(frozen=True)
class LeafConditionInput:
    cpe_match_index: int
    source_locator: str
    criteria: SourceFieldValue
    match_criteria_id: SourceFieldValue
    vulnerable: SourceFieldValue

    def __post_init__(self) -> None:
        _require_index(self.cpe_match_index, "cpe_match_index")
        _require_text(self.source_locator, "source_locator")
        for name in ("criteria", "match_criteria_id", "vulnerable"):
            if not isinstance(getattr(self, name), SourceFieldValue):
                raise TypeError("{} must be a SourceFieldValue.".format(name))


@dataclass(frozen=True)
class UnknownConditionInput:
    """An unresolved logical branch with provenance but no synthetic Claim."""

    source_locator: str
    reason_code: str

    def __post_init__(self) -> None:
        _require_text(self.source_locator, "source_locator")
        _require_text(self.reason_code, "reason_code")


@dataclass(frozen=True)
class NodeConditionInput:
    node_index: int
    operator: SourceFieldValue
    leaves: tuple[LeafConditionInput, ...]
    negate: SourceFieldValue
    completeness: ExpressionCompleteness = ExpressionCompleteness.COMPLETE
    unknown_conditions: tuple[UnknownConditionInput, ...] = ()
    cpe_match_count: int | None = None

    def __post_init__(self) -> None:
        _require_index(self.node_index, "node_index")
        if not isinstance(self.operator, SourceFieldValue) or not isinstance(self.negate, SourceFieldValue):
            raise TypeError("node operator and negate must be SourceFieldValue instances.")
        if not isinstance(self.completeness, ExpressionCompleteness):
            raise TypeError("node completeness must be an ExpressionCompleteness.")
        unknowns = _tuple_of(self.unknown_conditions, UnknownConditionInput, "unknown_conditions")
        object.__setattr__(self, "unknown_conditions", unknowns)
        leaves = _tuple_of(self.leaves, LeafConditionInput, "leaves")
        if self.cpe_match_count is not None and (type(self.cpe_match_count) is not int or self.cpe_match_count < 0):
            raise ValueError("cpe_match_count must be a non-negative integer or None.")
        if self.cpe_match_count is not None and any(
            leaf.cpe_match_index >= self.cpe_match_count for leaf in leaves
        ):
            raise ValueError("leaf cpe_match_index must be less than cpe_match_count.")
        if len({leaf.cpe_match_index for leaf in leaves}) != len(leaves):
            raise ValueError("cpe_match_index values must be unique within a node.")
        object.__setattr__(self, "leaves", leaves)


@dataclass(frozen=True)
class ConfigurationConditionInput:
    configuration_index: int
    nodes: tuple[NodeConditionInput, ...]
    operator: SourceFieldValue
    negate: SourceFieldValue
    completeness: ExpressionCompleteness = ExpressionCompleteness.COMPLETE
    unknown_conditions: tuple[UnknownConditionInput, ...] = ()
    unlocalized_completeness: bool = False

    def __post_init__(self) -> None:
        _require_index(self.configuration_index, "configuration_index")
        if not isinstance(self.operator, SourceFieldValue) or not isinstance(self.negate, SourceFieldValue):
            raise TypeError("configuration operator and negate must be SourceFieldValue instances.")
        if not isinstance(self.completeness, ExpressionCompleteness):
            raise TypeError("configuration completeness must be an ExpressionCompleteness.")
        if type(self.unlocalized_completeness) is not bool:
            raise TypeError("unlocalized_completeness must be bool.")
        unknowns = _tuple_of(self.unknown_conditions, UnknownConditionInput, "unknown_conditions")
        object.__setattr__(self, "unknown_conditions", unknowns)
        nodes = _tuple_of(self.nodes, NodeConditionInput, "nodes")
        if len({node.node_index for node in nodes}) != len(nodes):
            raise ValueError("node_index values must be unique within a configuration.")
        object.__setattr__(self, "nodes", nodes)


@dataclass(frozen=True)
class ConditionEvaluationInput:
    """One revision tree and applicability results for exactly one component."""

    vulnerability_id: int
    source_record_id: int
    source_record_revision_id: int
    extraction_id: int
    component: InventoryComponentRef
    configurations: tuple[ConfigurationConditionInput, ...]
    applicability_results: tuple[ClaimApplicabilityResult, ...]
    expression_completeness: ExpressionCompleteness
    completeness_reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in ("vulnerability_id", "source_record_id", "source_record_revision_id", "extraction_id"):
            _require_positive_id(getattr(self, name), name)
        if not isinstance(self.component, InventoryComponentRef):
            raise TypeError("component must be an InventoryComponentRef.")
        configurations = _tuple_of(self.configurations, ConfigurationConditionInput, "configurations")
        results = _tuple_of(self.applicability_results, ClaimApplicabilityResult, "applicability_results")
        reasons = _tuple_of(self.completeness_reasons, str, "completeness_reasons")
        if not isinstance(self.expression_completeness, ExpressionCompleteness):
            raise TypeError("expression_completeness must be an ExpressionCompleteness.")
        if len({item.configuration_index for item in configurations}) != len(configurations):
            raise ValueError("configuration_index values must be unique.")
        if len({item.claim_id for item in results}) != len(results):
            raise ValueError("applicability results must have unique claim_id values.")
        for result in results:
            selected = result.claim.selected_claim
            if (
                selected.vulnerability_id != self.vulnerability_id
                or result.source_record_id != self.source_record_id
                or result.source_record_revision_id != self.source_record_revision_id
                or result.extraction_id != self.extraction_id
                or result.component != self.component
            ):
                raise ValueError("Applicability result provenance/component does not match condition input.")
        object.__setattr__(self, "configurations", configurations)
        object.__setattr__(self, "applicability_results", results)
        object.__setattr__(self, "completeness_reasons", reasons)


@dataclass(frozen=True)
class ConditionLeafResult:
    configuration_index: int
    node_index: int
    cpe_match_index: int
    source_locator: str
    claim_id: int | None
    vulnerability_id: int
    source_record_id: int
    source_record_revision_id: int
    extraction_id: int
    component_id: int | None
    component_type: str
    component_is_virtual: bool
    truth: ConditionTruth
    mapping_reason: str

    def __post_init__(self) -> None:
        for name in ("configuration_index", "node_index", "cpe_match_index"):
            _require_index(getattr(self, name), name)
        if self.claim_id is not None:
            _require_positive_id(self.claim_id, "claim_id")
        for name in ("vulnerability_id", "source_record_id", "source_record_revision_id", "extraction_id"):
            _require_positive_id(getattr(self, name), name)
        if self.component_id is not None:
            _require_positive_id(self.component_id, "component_id")
        _require_text(self.component_type, "component_type")
        if type(self.component_is_virtual) is not bool:
            raise TypeError("component_is_virtual must be bool.")
        if self.component_is_virtual != (self.component_id is None):
            raise ValueError("component ID and virtual flag are inconsistent.")
        _require_text(self.source_locator, "source_locator")
        if not isinstance(self.truth, ConditionTruth):
            raise TypeError("truth must be a ConditionTruth.")
        _require_text(self.mapping_reason, "mapping_reason")


@dataclass(frozen=True)
class ConfigurationConditionResult:
    configuration_index: int
    truth: ConditionTruth
    leaves: tuple[ConditionLeafResult, ...]
    completeness: ExpressionCompleteness
    reason: str

    def __post_init__(self) -> None:
        _require_index(self.configuration_index, "configuration_index")
        if not isinstance(self.truth, ConditionTruth):
            raise TypeError("truth must be a ConditionTruth.")
        if not isinstance(self.completeness, ExpressionCompleteness):
            raise TypeError("completeness must be an ExpressionCompleteness.")
        object.__setattr__(self, "leaves", _tuple_of(self.leaves, ConditionLeafResult, "leaves"))
        _require_text(self.reason, "reason")


@dataclass(frozen=True)
class ConditionDeclaration:
    """The condition declaration issued for one exact Assessment rule.

    Instances are only created by ``AssessmentPolicy`` (one per validated
    rule). The wrapped rule is the single source of truth for the declared
    triple and condition structure; no public constructor accepts a bare
    ``ConditionStructure``.
    """

    rule: SourceExtractorRule

    def __post_init__(self) -> None:
        # Lazy import: assessment_policy imports this module at module level,
        # so a module-level edge back would be a cycle.
        from security_agent.assessment.assessment_policy import SourceExtractorRule

        if not isinstance(self.rule, SourceExtractorRule):
            raise TypeError("rule must be a SourceExtractorRule.")

    @property
    def structure(self) -> ConditionStructure:
        return self.rule.condition_structure

    @property
    def key(self) -> tuple[str, str, str]:
        return (
            self.rule.source_code,
            self.rule.extractor_code,
            self.rule.extractor_version,
        )


@dataclass(frozen=True)
class ClaimConditionContextResult:
    """One Claim's contribution through its own leaf and logical ancestors."""

    claim_id: int
    component_id: int | None
    component_type: str
    is_virtual: bool
    vulnerability_id: int
    source_record_id: int
    source_record_revision_id: int
    extraction_id: int
    configuration_index: int | None
    leaf_result: ConditionLeafResult | None
    leaf_truth: ConditionTruth
    configuration_truth: ConditionTruth
    claim_context_truth: ConditionTruth
    completeness: ExpressionCompleteness
    reason_code: str
    explanation: str
    structure: ConditionStructure
    declaration: ConditionDeclaration | None = None

    def __post_init__(self) -> None:
        _require_positive_id(self.claim_id, "claim_id")
        if self.component_id is not None:
            _require_positive_id(self.component_id, "component_id")
        _require_text(self.component_type, "component_type")
        if type(self.is_virtual) is not bool or self.is_virtual != (self.component_id is None):
            raise ValueError("is_virtual must agree with component_id.")
        for name in ("vulnerability_id", "source_record_id", "source_record_revision_id", "extraction_id"):
            _require_positive_id(getattr(self, name), name)
        if self.configuration_index is not None:
            _require_index(self.configuration_index, "configuration_index")
        if not isinstance(self.structure, ConditionStructure):
            raise TypeError("structure must be a ConditionStructure.")
        if self.declaration is not None and not isinstance(
            self.declaration, ConditionDeclaration
        ):
            raise TypeError("declaration must be a ConditionDeclaration or None.")
        if self.structure is not ConditionStructure.SOURCE_TREE:
            # The condition-free shape is pinned before leaf provenance so a
            # forged leaf is reported as a shape violation, not a provenance
            # mismatch.
            if self.leaf_result is not None:
                raise ValueError("A condition-free context must not contain a leaf result.")
            if self.configuration_index is not None:
                raise ValueError("A condition-free context must not contain a configuration index.")
        if self.leaf_result is not None:
            if not isinstance(self.leaf_result, ConditionLeafResult):
                raise TypeError("leaf_result must be a ConditionLeafResult or None.")
            leaf = self.leaf_result
            if (
                leaf.claim_id != self.claim_id
                or leaf.component_id != self.component_id
                or leaf.component_type != self.component_type
                or leaf.component_is_virtual != self.is_virtual
                or leaf.vulnerability_id != self.vulnerability_id
                or leaf.source_record_id != self.source_record_id
                or leaf.source_record_revision_id != self.source_record_revision_id
                or leaf.extraction_id != self.extraction_id
                or leaf.configuration_index != self.configuration_index
                or leaf.truth is not self.leaf_truth
            ):
                raise ValueError("leaf_result provenance must match the Claim context.")
        if not isinstance(self.leaf_truth, ConditionTruth):
            raise TypeError("leaf_truth must be a ConditionTruth.")
        if not isinstance(self.configuration_truth, ConditionTruth):
            raise TypeError("configuration_truth must be a ConditionTruth.")
        if not isinstance(self.claim_context_truth, ConditionTruth):
            raise TypeError("claim_context_truth must be a ConditionTruth.")
        is_tree = self.structure is ConditionStructure.SOURCE_TREE
        if is_tree:
            if self.leaf_result is None and self.claim_context_truth is not ConditionTruth.UNKNOWN:
                raise ValueError("A Claim without a confirmed leaf must have UNKNOWN contextual truth.")
            if self.claim_context_truth is ConditionTruth.TRUE and (
                self.leaf_truth is not ConditionTruth.TRUE
                or self.configuration_truth is not ConditionTruth.TRUE
                or self.leaf_result is None
                or self.leaf_result.mapping_reason != "exact_source_locator"
            ):
                raise ValueError("TRUE contextual truth requires a confirmed TRUE leaf and configuration.")
        if (
            self.leaf_result is not None
            and self.configuration_truth is ConditionTruth.FALSE
            and self.claim_context_truth is not ConditionTruth.FALSE
        ):
            raise ValueError("A false configuration cannot contain a positive Claim context.")
        if is_tree:
            if self.leaf_result is None and self.claim_context_truth is not ConditionTruth.UNKNOWN:
                raise ValueError("A Claim without a confirmed leaf must have UNKNOWN contextual truth.")
            if self.claim_context_truth is ConditionTruth.TRUE and (
                self.leaf_truth is not ConditionTruth.TRUE
                or self.configuration_truth is not ConditionTruth.TRUE
                or self.leaf_result is None
                or self.leaf_result.mapping_reason != "exact_source_locator"
            ):
                raise ValueError("TRUE contextual truth requires a confirmed TRUE leaf and configuration.")
        if self.configuration_truth is ConditionTruth.FALSE and self.claim_context_truth is not ConditionTruth.FALSE:
            raise ValueError("A false configuration cannot contain a positive Claim context.")
        if not isinstance(self.completeness, ExpressionCompleteness):
            raise TypeError("completeness must be an ExpressionCompleteness.")
        if not is_tree:
            if (
                self.leaf_truth is not ConditionTruth.TRUE
                or self.configuration_truth is not ConditionTruth.TRUE
                or self.claim_context_truth is not ConditionTruth.TRUE
            ):
                raise ValueError("A condition-free context has vacuously TRUE condition truths.")
            if self.completeness is not ExpressionCompleteness.COMPLETE:
                raise ValueError("A condition-free context must be complete.")
        if is_tree:
            if self.declaration is not None:
                raise ValueError("A source-tree context must not carry a declaration.")
        elif (
            self.declaration is None
            or self.declaration.structure is not ConditionStructure.CONDITION_FREE
        ):
            raise ValueError("A condition-free context requires its condition-free declaration.")
        _require_text(self.reason_code, "reason_code")
        _require_text(self.explanation, "explanation")


@dataclass(frozen=True)
class ClaimConditionProvenance:
    """Identity and component binding for one Claim condition context."""

    claim_id: int
    component_id: int | None
    component_type: str
    is_virtual: bool
    vulnerability_id: int
    source_record_id: int
    source_record_revision_id: int
    extraction_id: int

    def __post_init__(self) -> None:
        _require_positive_id(self.claim_id, "claim_id")
        if self.component_id is not None:
            _require_positive_id(self.component_id, "component_id")
        _require_text(self.component_type, "component_type")
        if type(self.is_virtual) is not bool or self.is_virtual != (self.component_id is None):
            raise ValueError("is_virtual must agree with component_id.")
        for name in (
            "vulnerability_id",
            "source_record_id",
            "source_record_revision_id",
            "extraction_id",
        ):
            _require_positive_id(getattr(self, name), name)


CONDITION_FREE_REASON_CODE = "no_condition_structure_declared"
CONDITION_FREE_EXPLANATION = (
    "The exact Assessment policy rule declares this source/extractor pair "
    "condition-free; no configuration context can alter this Claim's "
    "applicability."
)


def build_condition_free_context(
    *,
    declaration: ConditionDeclaration,
    provenance: ClaimConditionProvenance,
    reason_code: str = CONDITION_FREE_REASON_CODE,
    explanation: str = CONDITION_FREE_EXPLANATION,
) -> ClaimConditionContextResult:
    """Build the pinned condition-free context for a declared pair.

    The declaration is the only accepted binding: a bare ConditionStructure
    value is not a parameter, and a SOURCE_TREE declaration is rejected.
    """
    if not isinstance(declaration, ConditionDeclaration):
        raise TypeError("declaration must be a ConditionDeclaration.")
    if not isinstance(provenance, ClaimConditionProvenance):
        raise TypeError("provenance must be a ClaimConditionProvenance.")
    if declaration.structure is not ConditionStructure.CONDITION_FREE:
        raise ValueError(
            "A condition-free context requires a policy-declared "
            "condition-free source/extractor pair."
        )
    return ClaimConditionContextResult(
        claim_id=provenance.claim_id,
        component_id=provenance.component_id,
        component_type=provenance.component_type,
        is_virtual=provenance.is_virtual,
        vulnerability_id=provenance.vulnerability_id,
        source_record_id=provenance.source_record_id,
        source_record_revision_id=provenance.source_record_revision_id,
        extraction_id=provenance.extraction_id,
        configuration_index=None,
        leaf_result=None,
        leaf_truth=ConditionTruth.TRUE,
        configuration_truth=ConditionTruth.TRUE,
        claim_context_truth=ConditionTruth.TRUE,
        completeness=ExpressionCompleteness.COMPLETE,
        reason_code=reason_code,
        explanation=explanation,
        structure=ConditionStructure.CONDITION_FREE,
        declaration=declaration,
    )


class ConditionContextProducer:
    """Mint typed condition contexts for exact, policy-declared pairs.

    Stateless per call. The producer holds one AssessmentPolicy instance and
    re-verifies the exact rule for the Claim's triple on every call, so a
    condition-free context can only be produced for a triple that this exact
    policy instance declares CONDITION_FREE. SOURCE_TREE triples are refused:
    they must go through the source condition tree path.
    """

    def __init__(self, *, assessment_policy: AssessmentPolicy) -> None:
        # Lazy import: assessment_policy imports this module at module level.
        from security_agent.assessment.assessment_policy import AssessmentPolicy

        if not isinstance(assessment_policy, AssessmentPolicy):
            raise TypeError("assessment_policy must be an AssessmentPolicy.")
        self._assessment_policy = assessment_policy

    def produce(
        self,
        *,
        declaration: ConditionDeclaration,
        source_code: str,
        extractor_code: str,
        extractor_version: str,
        provenance: ClaimConditionProvenance,
        policy_version: str,
    ) -> ClaimConditionContextResult:
        from security_agent.assessment.exceptions import AssessmentIntegrityError

        if not isinstance(declaration, ConditionDeclaration):
            raise TypeError("declaration must be a ConditionDeclaration.")
        if not isinstance(provenance, ClaimConditionProvenance):
            raise TypeError("provenance must be a ClaimConditionProvenance.")
        for name, value in (
            ("source_code", source_code),
            ("extractor_code", extractor_code),
            ("extractor_version", extractor_version),
            ("policy_version", policy_version),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError("{} must be non-empty text.".format(name))
        rule = self._assessment_policy.rule_for(
            source_code, extractor_code, extractor_version
        )
        if rule is None:
            raise AssessmentIntegrityError(
                "No exact Assessment rule exists for this source/extractor/"
                "version triple; the condition structure is undeclared."
            )
        if declaration.rule is not rule:
            raise AssessmentIntegrityError(
                "The condition declaration was not issued by the exact live "
                "AssessmentPolicy rule for this Claim."
            )
        if self._assessment_policy.policy_version != policy_version:
            raise AssessmentIntegrityError(
                "Condition production policy version does not match "
                "AssessmentPolicy."
            )
        if rule.condition_structure is ConditionStructure.SOURCE_TREE:
            raise AssessmentIntegrityError(
                "SOURCE_TREE rules require the source condition tree path; "
                "condition-free contexts are only produced for declared "
                "condition-free pairs."
            )
        return build_condition_free_context(
            declaration=declaration, provenance=provenance
        )


@dataclass(frozen=True)
class ConditionEvaluationResult:
    leaves: tuple[ConditionLeafResult, ...]
    configurations: tuple[ConfigurationConditionResult, ...]
    expression_completeness: ExpressionCompleteness
    claim_contexts: tuple[ClaimConditionContextResult, ...] = ()
    diagnostics: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "leaves", _tuple_of(self.leaves, ConditionLeafResult, "leaves"))
        object.__setattr__(self, "configurations", _tuple_of(self.configurations, ConfigurationConditionResult, "configurations"))
        contexts = _tuple_of(self.claim_contexts, ClaimConditionContextResult, "claim_contexts")
        if len({item.claim_id for item in contexts}) != len(contexts):
            raise ValueError("claim_contexts must contain unique Claim IDs.")
        object.__setattr__(self, "claim_contexts", contexts)
        object.__setattr__(self, "diagnostics", _tuple_of(self.diagnostics, str, "diagnostics"))
        if not isinstance(self.expression_completeness, ExpressionCompleteness):
            raise TypeError("expression_completeness must be an ExpressionCompleteness.")
        if tuple(leaf for config in self.configurations for leaf in config.leaves) != self.leaves:
            raise ValueError("leaves must preserve per-configuration result order.")


class ConditionStructureError(ValueError):
    """The source tree is structurally invalid for current NVD API 2.0."""


class ConditionEvaluator:
    """Aggregate leaf applicability while retaining each Claim's own result."""

    def evaluate(self, data: ConditionEvaluationInput) -> ConditionEvaluationResult:
        if not isinstance(data, ConditionEvaluationInput):
            raise TypeError("data must be a ConditionEvaluationInput.")
        configurations, mapping_statuses, localized_unmatched_ids, unlocalized_unmatched_ids = _localize_unmatched_claims(
            data.configurations, data.applicability_results
        )
        by_locator: dict[str, list[ClaimApplicabilityResult]] = {}
        for item in data.applicability_results:
            by_locator.setdefault(item.source_locator, []).append(item)
        all_leaves: list[ConditionLeafResult] = []
        config_results: list[ConfigurationConditionResult] = []
        contextual_by_claim: dict[int, tuple[ConditionLeafResult, ConditionTruth, ConfigurationConditionResult, str]] = {}
        diagnostics = list(data.completeness_reasons)
        diagnostics.extend(
            "claim_mapping_conflicting_context:{}".format(item.source_locator)
            for item in data.applicability_results
            if mapping_statuses.get(item.claim_id) is _ClaimMappingStatus.CONFLICTING_CONTEXT
        )
        if data.expression_completeness is not ExpressionCompleteness.COMPLETE:
            diagnostics.append("global_expression_incomplete")
        for config in configurations:
            diagnostics.extend(
                "{}:{}".format(item.reason_code, item.source_locator)
                for item in config.unknown_conditions
            )
            for node in config.nodes:
                diagnostics.extend(
                    "{}:{}".format(item.reason_code, item.source_locator)
                    for item in node.unknown_conditions
                )

        for config in configurations:
            config_leaf_results: list[ConditionLeafResult] = []
            node_truths: list[ConditionTruth] = []
            node_leaf_contexts: list[list[tuple[ConditionLeafResult, ConditionTruth]]] = []
            mapping_incomplete = False
            unsupported_negate = False
            config_index = config.configuration_index
            for node in config.nodes:
                node_operator = _operator(node.operator, required=True, locator="/configurations/{}/nodes/{}/operator".format(config_index, node.node_index))
                node_values: list[ConditionTruth] = []
                node_unsupported = False
                for leaf in node.leaves:
                    locator = _leaf_locator(config_index, node.node_index, leaf.cpe_match_index)
                    if leaf.source_locator != locator:
                        raise ConditionStructureError("source_locator does not match the Revision leaf path.")
                    candidates = by_locator.get(locator, ())
                    selected: ClaimApplicabilityResult | None = candidates[0] if len(candidates) == 1 else None
                    reason = "exact_source_locator"
                    truth = ConditionTruth.UNKNOWN
                    claim_id = None
                    if len(candidates) > 1:
                        reason = "duplicate_applicability_for_leaf"
                        mapping_incomplete = True
                    elif selected is None:
                        reason = "claim_applicability_missing_for_leaf"
                        mapping_incomplete = True
                    else:
                        claim_id = selected.claim_id
                        if mapping_statuses.get(selected.claim_id) is not _ClaimMappingStatus.MATCHED:
                            reason = "claim_leaf_context_mismatch"
                            mapping_incomplete = True
                        else:
                            truth = ConditionTruth(selected.truth.value)
                            if (
                                not leaf.vulnerable.present
                                or not leaf.vulnerable.valid
                                or type(leaf.vulnerable.value) is not bool
                            ):
                                truth = ConditionTruth.UNKNOWN
                                reason = "vulnerable_source_value_incomplete"
                                mapping_incomplete = True
                    ref = data.component
                    leaf_result = ConditionLeafResult(
                        configuration_index=config_index,
                        node_index=node.node_index,
                        cpe_match_index=leaf.cpe_match_index,
                        source_locator=locator,
                        claim_id=claim_id,
                        vulnerability_id=data.vulnerability_id,
                        source_record_id=data.source_record_id,
                        source_record_revision_id=data.source_record_revision_id,
                        extraction_id=data.extraction_id,
                        component_id=ref.component_id,
                        component_type=ref.component_type,
                        component_is_virtual=ref.is_virtual,
                        truth=truth,
                        mapping_reason=reason,
                    )
                    config_leaf_results.append(leaf_result)
                    node_values.append(truth)
                    if reason != "exact_source_locator":
                        diagnostics.append("{}:{}".format(reason, locator))
                node_values.extend(ConditionTruth.UNKNOWN for _ in node.unknown_conditions)
                if node.completeness is not ExpressionCompleteness.COMPLETE and not node.unknown_conditions:
                    node_values.append(ConditionTruth.UNKNOWN)
                if node_operator is None:
                    node_truth = ConditionTruth.UNKNOWN
                    unsupported_negate = True
                    node_unsupported = True
                else:
                    node_truth = _combine(node_operator, node_values)
                node_negate = _optional_boolean(node.negate)
                if node_negate is None and node.negate.present:
                    node_truth = ConditionTruth.UNKNOWN
                    unsupported_negate = True
                    node_unsupported = True
                elif node_negate is True:
                    node_truth = ConditionTruth.UNKNOWN
                    unsupported_negate = True
                    node_unsupported = True
                node_truths.append(node_truth)
                leaf_contexts: list[tuple[ConditionLeafResult, ConditionTruth]] = []
                for leaf_position, leaf_result in enumerate(config_leaf_results[-len(node.leaves):] if node.leaves else ()):
                    if node_unsupported:
                        contextual_truth = ConditionTruth.UNKNOWN
                    else:
                        contextual_truth = _claim_contribution(
                            node_operator, node_values, leaf_position, node_truth
                        )
                    leaf_contexts.append((leaf_result, contextual_truth))
                node_leaf_contexts.append(leaf_contexts)

            config_operator = _operator(config.operator, required=False, locator="/configurations/{}/operator".format(config_index))
            config_negate = _optional_boolean(config.negate)
            malformed_optional = (
                (config.operator.present and config_operator is None)
                or (config.negate.present and config_negate is None)
            )
            config_values = list(node_truths)
            config_values.extend(ConditionTruth.UNKNOWN for _ in config.unknown_conditions)
            if not config.nodes:
                aggregate = ConditionTruth.UNKNOWN
                reason = "configuration_has_no_nodes"
            elif malformed_optional:
                aggregate = ConditionTruth.UNKNOWN
                reason = "configuration_logical_field_unsupported"
            elif config_operator is None and not config.operator.present and len(config.nodes) == 1 and len(config_values) == 1:
                aggregate = node_truths[0]
                reason = "single_node_configuration_operator_absent"
            elif config_operator is None:
                aggregate = ConditionTruth.UNKNOWN
                reason = "configuration_operator_missing_multiple_nodes"
            else:
                aggregate = _combine(config_operator, config_values)
                reason = "configuration_expression_evaluated"
            if config_negate is True:
                aggregate = ConditionTruth.UNKNOWN

            completeness = _config_completeness(
                data.expression_completeness,
                mapping_incomplete,
                (
                    not config.nodes
                    or config.completeness is not ExpressionCompleteness.COMPLETE
                    or bool(config.unknown_conditions)
                    or any(
                        node.completeness is not ExpressionCompleteness.COMPLETE or bool(node.unknown_conditions)
                        for node in config.nodes
                    )
                    or malformed_optional
                    or unsupported_negate
                    or config_negate is True
                    or (config_operator is None and len(config.nodes) > 1)
                ),
            )
            config_result = ConfigurationConditionResult(
                config_index, aggregate, tuple(config_leaf_results), completeness, reason
            )
            config_results.append(config_result)
            for node_position, leaf_contexts in enumerate(node_leaf_contexts):
                for leaf_result, node_context in leaf_contexts:
                    if (
                        malformed_optional
                        or config_negate is True
                        or _configuration_has_unlocalized_completeness(config)
                    ):
                        contextual_truth = ConditionTruth.UNKNOWN
                    elif config_operator is None and not config.operator.present and len(config.nodes) == 1 and len(config_values) == 1:
                        contextual_truth = node_context
                    elif config_operator is None:
                        contextual_truth = ConditionTruth.UNKNOWN
                    else:
                        contextual_truth = _claim_contribution(
                            config_operator, config_values, node_position, aggregate, node_context
                        )
                    if leaf_result.mapping_reason == "claim_leaf_context_mismatch":
                        context_reason = "claim_mapping_conflicting_context"
                    elif leaf_result.mapping_reason != "exact_source_locator":
                        context_reason = "claim_leaf_mapping_unconfirmed"
                    elif _configuration_has_unlocalized_completeness(config):
                        context_reason = "configuration_completeness_unlocalized"
                    elif contextual_truth is ConditionTruth.UNKNOWN:
                        context_reason = "configuration_context_unknown"
                    elif contextual_truth is ConditionTruth.FALSE:
                        context_reason = "claim_branch_not_satisfied"
                    else:
                        context_reason = "claim_branch_satisfied"
                    contextual_by_claim[leaf_result.claim_id] = (
                        leaf_result, contextual_truth, config_result, context_reason
                    )
            all_leaves.extend(config_leaf_results)

        unmatched_results = tuple(
            result for result in data.applicability_results
            if result.claim_id in localized_unmatched_ids or result.claim_id in unlocalized_unmatched_ids
        )
        for result in unmatched_results:
            diagnostics.append("claim_without_revision_leaf:{}".format(result.source_locator))
        overall = data.expression_completeness
        if unmatched_results and overall is ExpressionCompleteness.COMPLETE:
            overall = ExpressionCompleteness.INCOMPLETE
        if unlocalized_unmatched_ids:
            config_results = [
                ConfigurationConditionResult(
                    item.configuration_index,
                    item.truth,
                    item.leaves,
                    ExpressionCompleteness.INCOMPLETE,
                    item.reason,
                )
                for item in config_results
            ]
        if any(item.completeness is ExpressionCompleteness.INCOMPLETE for item in config_results) and overall is ExpressionCompleteness.COMPLETE:
            overall = ExpressionCompleteness.INCOMPLETE
        contexts: list[ClaimConditionContextResult] = []
        config_by_index = {item.configuration_index: item for item in config_results}
        for result in data.applicability_results:
            selected = result.claim.selected_claim
            stored_index = selected.claim.configuration_context.get("configuration_index")
            config_index = stored_index if type(stored_index) is int and stored_index >= 0 else None
            mapped = contextual_by_claim.get(result.claim_id)
            if mapped is not None:
                leaf_result, contextual_truth, config_result, reason_code = mapped
                config_result = config_by_index.get(config_result.configuration_index, config_result)
                config_index = config_result.configuration_index
                leaf_truth = leaf_result.truth
                configuration_truth = config_result.truth
                completeness = config_result.completeness
                if data.expression_completeness is not ExpressionCompleteness.COMPLETE:
                    contextual_truth = ConditionTruth.UNKNOWN
                    reason_code = "global_expression_incomplete"
                elif mapping_statuses.get(result.claim_id) is _ClaimMappingStatus.CONFLICTING_CONTEXT:
                    contextual_truth = ConditionTruth.UNKNOWN
                    reason_code = "claim_mapping_conflicting_context"
                elif unlocalized_unmatched_ids:
                    contextual_truth = ConditionTruth.UNKNOWN
                    reason_code = "unmatched_claim_location_unknown"
            else:
                leaf_result = None
                leaf_truth = ConditionTruth.UNKNOWN
                config_result = config_by_index.get(config_index) if config_index is not None else None
                configuration_truth = config_result.truth if config_result is not None else ConditionTruth.UNKNOWN
                contextual_truth = ConditionTruth.UNKNOWN
                completeness = config_result.completeness if config_result is not None else ExpressionCompleteness.UNKNOWN
                if mapping_statuses.get(result.claim_id) is _ClaimMappingStatus.CONFLICTING_CONTEXT:
                    reason_code = "claim_mapping_conflicting_context"
                elif result.claim_id in unlocalized_unmatched_ids:
                    reason_code = "unmatched_claim_location_unknown"
                elif result.claim_id in localized_unmatched_ids:
                    reason_code = "unmatched_claim_localized_unknown"
                else:
                    reason_code = "claim_has_no_confirmed_revision_leaf"
            ref = data.component
            contexts.append(ClaimConditionContextResult(
                claim_id=result.claim_id,
                component_id=ref.component_id,
                component_type=ref.component_type,
                is_virtual=ref.is_virtual,
                vulnerability_id=data.vulnerability_id,
                source_record_id=data.source_record_id,
                source_record_revision_id=data.source_record_revision_id,
                extraction_id=data.extraction_id,
                configuration_index=config_index,
                leaf_result=leaf_result,
                leaf_truth=leaf_truth,
                configuration_truth=configuration_truth,
                claim_context_truth=contextual_truth,
                completeness=completeness,
                reason_code=reason_code,
                explanation=(
                    "The expression is globally incomplete, so the Claim's logical path cannot establish a positive result."
                    if reason_code == "global_expression_incomplete"
                    else "An unmatched Claim could not be localized; positive contexts in this source expression are blocked."
                    if reason_code == "unmatched_claim_location_unknown"
                    else "The Claim locator or logical context conflicts with the saved Revision."
                    if reason_code == "claim_mapping_conflicting_context"
                    else "The unmatched Claim was localized as an unknown branch without creating a synthetic Claim."
                    if reason_code == "unmatched_claim_localized_unknown"
                    else "Claim context was evaluated against its exact Revision leaf and logical ancestors."
                    if leaf_result is not None
                    else "No exact Revision leaf was confirmed for this Claim."
                ),
                structure=ConditionStructure.SOURCE_TREE,
            ))
        return ConditionEvaluationResult(tuple(all_leaves), tuple(config_results), overall, tuple(contexts), tuple(diagnostics))


def _claim_matches_leaf(
    result: ClaimApplicabilityResult,
    config: ConfigurationConditionInput,
    node: NodeConditionInput,
    leaf: LeafConditionInput,
) -> bool:
    draft = result.claim.selected_claim.claim
    context = draft.configuration_context
    if result.source_locator != leaf.source_locator:
        return False
    if result.source_locator != _leaf_locator(
        config.configuration_index, node.node_index, leaf.cpe_match_index
    ):
        return False
    if node.cpe_match_count is None or leaf.cpe_match_index >= node.cpe_match_count:
        return False
    for key, value in (
        ("configuration_index", config.configuration_index),
        ("node_index", node.node_index),
        ("cpe_match_index", leaf.cpe_match_index),
    ):
        if type(context.get(key)) is not int or context.get(key) != value:
            return False
    if context.get("node_operator") != _stored_text(node.operator):
        return False
    if not _context_optional_matches(context, "configuration_operator", config.operator, _stored_text):
        return False
    if not _context_optional_matches(context, "configuration_negate", config.negate, _stored_bool):
        return False
    if not _context_optional_matches(context, "node_negate", node.negate, _stored_bool):
        return False
    if not _context_optional_matches(context, "match_criteria_id", leaf.match_criteria_id, _stored_text):
        return False
    if draft.cpe_2_3 != _stored_text(leaf.criteria):
        return False
    if draft.vulnerable != _stored_bool(leaf.vulnerable):
        return False
    if not leaf.vulnerable.present or not leaf.vulnerable.valid or type(leaf.vulnerable.value) is not bool:
        if draft.parser_status is ClaimParserStatus.PARSED:
            return False
    return True


def _localize_unmatched_claims(configurations, applicability_results):
    """Validate every Claim mapping, then localize unresolved branches when justified."""
    configs = list(configurations)
    leaf_locations = {}
    for config_position, config in enumerate(configs):
        for node_position, node in enumerate(config.nodes):
            for leaf in node.leaves:
                leaf_locations.setdefault(leaf.source_locator, []).append(
                    (config_position, node_position, config, node, leaf)
                )
    claims_by_locator: dict[str, list[ClaimApplicabilityResult]] = {}
    for result in applicability_results:
        claims_by_locator.setdefault(result.source_locator, []).append(result)

    mapping_statuses: dict[int, _ClaimMappingStatus] = {}
    localized: set[int] = set()
    unlocalized: set[int] = set()

    for result in applicability_results:
        locations = leaf_locations.get(result.source_locator, ())
        if locations:
            # A locator identifies a candidate only. It confirms mapping only
            # when it is unique and every saved field agrees with the Revision.
            located_configuration_indices = {
                location[2].configuration_index for location in locations
            }
            context_configuration_index = (
                result.claim.selected_claim.claim.configuration_context.get("configuration_index")
            )
            configuration_confirmed = (
                len(located_configuration_indices) == 1
                and type(context_configuration_index) is int
                and context_configuration_index in located_configuration_indices
            )
            if not configuration_confirmed:
                unlocalized.add(result.claim_id)
                mapping_statuses[result.claim_id] = _ClaimMappingStatus.CONFLICTING_CONTEXT
                continue

            if len(locations) == 1 and len(claims_by_locator[result.source_locator]) == 1:
                config_position, _, config, node, leaf = locations[0]
                if _claim_matches_leaf(result, config, node, leaf):
                    mapping_statuses[result.claim_id] = _ClaimMappingStatus.MATCHED
                    continue
            config_position = next(
                location[0]
                for location in locations
                if location[2].configuration_index == context_configuration_index
            )
            configs[config_position] = replace(
                configs[config_position],
                completeness=ExpressionCompleteness.INCOMPLETE,
                unlocalized_completeness=True,
            )
            mapping_statuses[result.claim_id] = _ClaimMappingStatus.CONFLICTING_CONTEXT
            continue

        claim = result.claim.selected_claim.claim
        context = claim.configuration_context
        coordinates = _parse_leaf_locator(result.source_locator)
        context_config = context.get("configuration_index")
        context_node = context.get("node_index")
        if coordinates is not None:
            config_index, node_index, match_index = coordinates
            if result.source_locator != _leaf_locator(config_index, node_index, match_index):
                unlocalized.add(result.claim_id)
                mapping_statuses[result.claim_id] = _ClaimMappingStatus.CONFLICTING_CONTEXT
                continue
            if type(context_config) is not int or context_config != config_index:
                unlocalized.add(result.claim_id)
                mapping_statuses[result.claim_id] = _ClaimMappingStatus.CONFLICTING_CONTEXT
                continue
            locator_confirms_leaf = True
        elif type(context_config) is int and context_config >= 0:
            config_index = context_config
            node_index = None
            match_index = None
            locator_confirms_leaf = False
        else:
            unlocalized.add(result.claim_id)
            mapping_statuses[result.claim_id] = _ClaimMappingStatus.UNLOCATABLE
            continue

        config_position = next(
            (index for index, item in enumerate(configs) if item.configuration_index == config_index),
            None,
        )
        if config_position is None:
            # An index named by a Claim is not proof that the Revision has
            # that configuration. Keep the uncertainty at expression scope.
            unlocalized.add(result.claim_id)
            mapping_statuses[result.claim_id] = _ClaimMappingStatus.UNLOCATABLE
            continue

        config = configs[config_position]
        if not _unmatched_configuration_context_matches(context, config):
            context_conflicts = not (
                _context_source_field_matches(context, "configuration_operator", config.operator)
                and _context_source_field_matches(context, "configuration_negate", config.negate)
            )
            configs[config_position] = replace(
                config,
                completeness=ExpressionCompleteness.INCOMPLETE,
                unlocalized_completeness=True,
            )
            localized.add(result.claim_id)
            mapping_statuses[result.claim_id] = (
                _ClaimMappingStatus.CONFLICTING_CONTEXT
                if context_conflicts
                else _ClaimMappingStatus.UNMATCHED
            )
            continue

        # A malformed/unparseable locator can identify a configuration, but it
        # cannot prove that this Claim is a sibling at a particular node.
        if not locator_confirms_leaf or type(context_node) is not int or context_node != node_index:
            configs[config_position] = replace(
                config,
                completeness=ExpressionCompleteness.INCOMPLETE,
                unlocalized_completeness=True,
            )
            localized.add(result.claim_id)
            mapping_statuses[result.claim_id] = (
                _ClaimMappingStatus.CONFLICTING_CONTEXT
                if locator_confirms_leaf
                else _ClaimMappingStatus.UNMATCHED
            )
            continue

        if type(context.get("cpe_match_index")) is not int or context["cpe_match_index"] != match_index:
            configs[config_position] = replace(
                config,
                completeness=ExpressionCompleteness.INCOMPLETE,
                unlocalized_completeness=True,
            )
            localized.add(result.claim_id)
            mapping_statuses[result.claim_id] = _ClaimMappingStatus.CONFLICTING_CONTEXT
            continue

        node_position = next(
            (index for index, item in enumerate(config.nodes) if item.node_index == node_index),
            None,
        )
        if node_position is None:
            # The configuration is known, but the missing node's operator and
            # negate cannot be checked against the Revision.
            configs[config_position] = replace(
                config,
                completeness=ExpressionCompleteness.INCOMPLETE,
                unlocalized_completeness=True,
            )
            localized.add(result.claim_id)
            mapping_statuses[result.claim_id] = _ClaimMappingStatus.UNMATCHED
            continue

        node = config.nodes[node_position]
        if any(leaf.cpe_match_index == match_index for leaf in node.leaves):
            # The locator identifies an existing Revision leaf; this is a
            # provenance conflict, not a safely localizable missing branch.
            configs[config_position] = replace(
                config,
                completeness=ExpressionCompleteness.INCOMPLETE,
                unlocalized_completeness=True,
            )
            localized.add(result.claim_id)
            mapping_statuses[result.claim_id] = _ClaimMappingStatus.CONFLICTING_CONTEXT
            continue

        if not _unmatched_node_context_matches(context, config, node, match_index):
            configs[config_position] = replace(
                config,
                completeness=ExpressionCompleteness.INCOMPLETE,
                unlocalized_completeness=True,
            )
            localized.add(result.claim_id)
            mapping_statuses[result.claim_id] = _ClaimMappingStatus.CONFLICTING_CONTEXT
            continue

        marker = UnknownConditionInput(result.source_locator, "claim_without_revision_leaf")
        nodes = list(config.nodes)
        nodes[node_position] = replace(
            node,
            completeness=ExpressionCompleteness.INCOMPLETE,
            unknown_conditions=_append_unknown(node.unknown_conditions, marker),
        )
        configs[config_position] = replace(config, nodes=tuple(nodes))
        localized.add(result.claim_id)
        mapping_statuses[result.claim_id] = _ClaimMappingStatus.UNMATCHED

    return (
        tuple(sorted(configs, key=lambda item: item.configuration_index)),
        mapping_statuses,
        localized,
        unlocalized,
    )


def _unmatched_configuration_context_matches(context, config):
    if not _context_source_field_matches(context, "configuration_operator", config.operator):
        return False
    if not _context_source_field_matches(context, "configuration_negate", config.negate):
        return False
    operator = _operator(
        config.operator,
        required=False,
        locator="/configurations/{}/operator".format(config.configuration_index),
    )
    negate = _optional_boolean(config.negate)
    if config.operator.present and operator is None:
        return False
    if operator is None and (len(config.nodes) != 1):
        return False
    if negate is None or negate is True:
        return False
    return True


def _unmatched_node_context_matches(context, config, node, match_index):
    if type(context.get("node_index")) is not int or context["node_index"] != node.node_index:
        return False
    if not _context_source_field_matches(context, "node_operator", node.operator):
        return False
    if not _context_source_field_matches(context, "node_negate", node.negate):
        return False
    operator = _operator(
        node.operator,
        required=True,
        locator="/configurations/{}/nodes/{}/operator".format(config.configuration_index, node.node_index),
    )
    negate = _optional_boolean(node.negate)
    return (
        operator is not None
        and negate is False
        and node.cpe_match_count is not None
        and match_index < node.cpe_match_count
    )


def _context_source_field_matches(context, key, field):
    if (key in context) != field.present:
        return False
    if not field.present:
        return True
    return field.valid and context[key] == field.value


def _append_unknown(existing, marker):
    if any(item.source_locator == marker.source_locator for item in existing):
        return existing
    return (*existing, marker)


def _configuration_has_unlocalized_completeness(config):
    if config.unlocalized_completeness:
        return True
    if config.completeness is ExpressionCompleteness.COMPLETE:
        return False
    has_localized_branch = bool(config.unknown_conditions) or any(
        node.completeness is not ExpressionCompleteness.COMPLETE or bool(node.unknown_conditions)
        for node in config.nodes
    )
    return not has_localized_branch


def _parse_leaf_locator(locator):
    parts = locator.split("/")
    if len(parts) != 7 or parts[0] != "" or parts[1] != "configurations" or parts[3] != "nodes" or parts[5] != "cpeMatch":
        return None
    try:
        indices = tuple(int(parts[index]) for index in (2, 4, 6))
    except ValueError:
        return None
    return indices if all(index >= 0 for index in indices) else None


def _context_optional_matches(context, key, field: SourceFieldValue, projection) -> bool:
    if (key in context) != field.present:
        return False
    return not field.present or context.get(key) == projection(field)


def _stored_text(field: SourceFieldValue):
    return field.value if isinstance(field.value, str) else None


def _stored_bool(field: SourceFieldValue):
    return field.value if type(field.value) is bool else None


def _operator(field: SourceFieldValue, *, required: bool, locator: str) -> LogicalOperator | None:
    if required and (not field.present or field.value is None):
        raise ConditionStructureError("required node.operator is missing or null at {}".format(locator))
    if not field.valid or not isinstance(field.value, str):
        return None
    try:
        return LogicalOperator(field.value)
    except ValueError:
        return None


def _optional_boolean(field: SourceFieldValue) -> bool | None:
    if not field.present:
        return False
    if not field.valid or type(field.value) is not bool:
        return None
    return field.value


def _combine(operator: LogicalOperator, values: list[ConditionTruth]) -> ConditionTruth:
    if not values:
        return ConditionTruth.UNKNOWN
    if operator is LogicalOperator.AND:
        if ConditionTruth.FALSE in values:
            return ConditionTruth.FALSE
        if ConditionTruth.NEEDS_REVIEW in values:
            return ConditionTruth.NEEDS_REVIEW
        if ConditionTruth.UNKNOWN in values:
            return ConditionTruth.UNKNOWN
        return ConditionTruth.TRUE
    if ConditionTruth.TRUE in values:
        return ConditionTruth.TRUE
    if ConditionTruth.NEEDS_REVIEW in values:
        return ConditionTruth.NEEDS_REVIEW
    if ConditionTruth.UNKNOWN in values:
        return ConditionTruth.UNKNOWN
    return ConditionTruth.FALSE


def _claim_contribution(
    operator: LogicalOperator,
    values: list[ConditionTruth],
    child_index: int,
    aggregate: ConditionTruth,
    child_context: ConditionTruth | None = None,
) -> ConditionTruth:
    """Propagate a child's own contribution without borrowing a sibling OR proof."""
    own = values[child_index] if child_context is None else child_context
    if aggregate is ConditionTruth.FALSE:
        return ConditionTruth.FALSE
    if aggregate is ConditionTruth.UNKNOWN:
        return own if own is not ConditionTruth.TRUE else ConditionTruth.UNKNOWN
    if aggregate is ConditionTruth.NEEDS_REVIEW:
        return own if own in (ConditionTruth.FALSE, ConditionTruth.UNKNOWN) else ConditionTruth.NEEDS_REVIEW
    if operator is LogicalOperator.AND:
        return own
    return own


def _config_completeness(overall, mapping_incomplete, structural_incomplete):
    if overall is ExpressionCompleteness.UNKNOWN:
        return overall
    if overall is ExpressionCompleteness.INCOMPLETE or mapping_incomplete or structural_incomplete:
        return ExpressionCompleteness.INCOMPLETE
    return ExpressionCompleteness.COMPLETE


def _leaf_locator(configuration_index, node_index, match_index):
    return "/configurations/{}/nodes/{}/cpeMatch/{}".format(configuration_index, node_index, match_index)


def _tuple_of(value, expected, name):
    if isinstance(value, (str, bytes)):
        raise TypeError("{} must be a sequence of {} values.".format(name, expected.__name__))
    try:
        result = tuple(value)
    except TypeError as error:
        raise TypeError("{} must be a sequence.".format(name)) from error
    if any(not isinstance(item, expected) for item in result):
        raise TypeError("{} must contain {} values.".format(name, expected.__name__))
    return result


def _require_index(value, name):
    if type(value) is not int or value < 0:
        raise ValueError("{} must be a non-negative integer.".format(name))


def _require_positive_id(value, name):
    if type(value) is not int or value <= 0:
        raise ValueError("{} must be a positive integer.".format(name))


def _require_text(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be non-empty text.".format(name))
