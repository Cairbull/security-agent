"""Pure product/version applicability and final Claim outcome evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from security_agent.assessment.product_matching import (
    ClaimProductIdentity,
    InventoryProductIdentity,
    ProductMatchOutcome,
    ProductMatchReason,
    ProductMatchResult,
    ProductMatcher,
)
from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.version_comparison import (
    VersionComparisonOutcome,
    VersionComparisonResult,
    VersionComparatorRegistry,
    VersionValue,
)
from security_agent.vulnerability.affected_product_drafts import ClaimParserStatus

if TYPE_CHECKING:
    from security_agent.assessment.claim_source_context import ClaimSourceContext
    from security_agent.assessment.claim_version_scope import ClaimVersionScope
    from security_agent.assessment.condition_evaluation import (
        ClaimConditionContextResult,
    )


class InventoryPresence(StrEnum):
    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"
    MISSING = "missing"


class ClaimOutcome(StrEnum):
    AFFECTED = "affected"
    NOT_APPLICABLE = "not_applicable"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"
    NEEDS_REVIEW = "needs_review"


class ClaimDecisionBasis(StrEnum):
    INVENTORY_STATE = "inventory_state"
    SOURCE_APPLICABILITY_ASSERTION = "source_applicability_assertion"
    CLAIM_NOT_APPLICABLE = "claim_not_applicable"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


class VersionScopeOutcome(StrEnum):
    WITHIN_SCOPE = "within_scope"
    OUTSIDE_SCOPE = "outside_scope"
    UNKNOWN = "unknown"


class InventoryVersionSource(StrEnum):
    DISTRIBUTION = "distribution"
    PACKAGE = "package"
    UPSTREAM = "upstream"


class ApplicabilityTruth(StrEnum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"
    NEEDS_REVIEW = "needs_review"


@dataclass(frozen=True)
class InventoryComponentRef:
    """Stable identity for a concrete component or a virtual Inventory slot."""

    component_id: int | None
    component_type: str
    is_virtual: bool
    inventory_snapshot_id: int

    def __post_init__(self) -> None:
        if self.component_id is not None and (type(self.component_id) is not int or self.component_id <= 0):
            raise ValueError("component_id must be a positive integer or None.")
        _require_positive_id(self.inventory_snapshot_id, "inventory_snapshot_id")
        _require_text(self.component_type, "component_type")
        if type(self.is_virtual) is not bool:
            raise TypeError("is_virtual must be bool.")
        if self.is_virtual != (self.component_id is None):
            raise ValueError("virtual components have no component_id; persisted components require one.")


@dataclass(frozen=True)
class ClaimData:
    """Claim identity and provenance derived from the selected persisted Claim."""

    selected_claim: SelectedClaim

    def __post_init__(self) -> None:
        if not isinstance(self.selected_claim, SelectedClaim):
            raise TypeError("selected_claim must be a SelectedClaim.")

    @property
    def claim_id(self) -> int:
        return self.selected_claim.claim_id

    @property
    def identity(self) -> ClaimProductIdentity:
        draft = self.selected_claim.claim
        return ClaimProductIdentity(
            vendor=draft.vendor,
            product=draft.product,
            cpe_2_3=draft.cpe_2_3,
            ecosystem=draft.ecosystem,
            package_identifier=draft.package_identifier,
        )


@dataclass(frozen=True)
class InventoryComponentData:
    """One Inventory component/slot with its version sources kept distinct."""

    ref: InventoryComponentRef
    presence: InventoryPresence
    identity: InventoryProductIdentity
    distribution_version: VersionValue | None = None
    package_version: VersionValue | None = None
    upstream_version: VersionValue | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.ref, InventoryComponentRef):
            raise TypeError("ref must be an InventoryComponentRef.")
        if not isinstance(self.presence, InventoryPresence):
            raise TypeError("presence must be an InventoryPresence.")
        if not isinstance(self.identity, InventoryProductIdentity):
            raise TypeError("identity must be an InventoryProductIdentity.")
        if self.identity.component_type != self.ref.component_type:
            raise ValueError("Inventory identity component_type must match component ref.")
        if self.ref.is_virtual and any(
            getattr(self.identity, name) is not None
            for name in ("package_name", "package_id", "installation_source", "distribution_name")
        ):
            raise ValueError("virtual slots must not carry a concrete product identity.")
        if self.presence is InventoryPresence.ABSENT and self.ref.component_type != "nginx":
            raise ValueError("explicit absence is supported only for the nginx component.")
        if self.ref.is_virtual and self.presence not in (InventoryPresence.MISSING, InventoryPresence.UNKNOWN):
            raise ValueError("a virtual component slot must have missing or unknown presence.")
        if self.presence is InventoryPresence.MISSING and not self.ref.is_virtual:
            raise ValueError("missing presence is represented by a virtual component slot.")
        if self.presence is not InventoryPresence.PRESENT and any(
            getattr(self.identity, name) is not None
            for name in ("package_name", "package_id", "installation_source", "distribution_name")
        ):
            raise ValueError("non-present components must not carry concrete product identity.")
        for name in ("distribution_version", "package_version", "upstream_version"):
            value = getattr(self, name)
            if value is not None and not isinstance(value, VersionValue):
                raise TypeError("{} must be a VersionValue or None.".format(name))
        if self.ref.is_virtual and any(
            value is not None
            for value in (self.distribution_version, self.package_version, self.upstream_version)
        ):
            raise ValueError("virtual slots must not carry concrete version values.")
        if self.presence is not InventoryPresence.PRESENT and any(
            value is not None
            for value in (self.distribution_version, self.package_version, self.upstream_version)
        ):
            raise ValueError("non-present components must not carry concrete version values.")
        if self.ref.component_type == "operating_system" and (
            self.package_version is not None or self.upstream_version is not None
        ):
            raise ValueError("OS components only support distribution_version.")
        if self.ref.component_type == "nginx" and self.distribution_version is not None:
            raise ValueError("NGINX components do not support distribution_version.")

    def version_for(self, source: InventoryVersionSource | None) -> VersionValue | None:
        if source is None:
            return None
        if not isinstance(source, InventoryVersionSource):
            raise TypeError("version_source must be an InventoryVersionSource or None.")
        if source is InventoryVersionSource.DISTRIBUTION:
            return self.distribution_version
        if source is InventoryVersionSource.PACKAGE:
            return self.package_version
        return self.upstream_version


@dataclass(frozen=True)
class ClaimVersionEvaluationResult:
    outcome: VersionScopeOutcome
    inventory_version: VersionValue | None
    version_source: InventoryVersionSource | None
    comparisons: tuple[VersionComparisonResult, ...]
    reason_code: str
    explanation: str

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, VersionScopeOutcome):
            raise TypeError("outcome must be a VersionScopeOutcome.")
        if self.inventory_version is not None and not isinstance(self.inventory_version, VersionValue):
            raise TypeError("inventory_version must be a VersionValue or None.")
        if self.version_source is not None and not isinstance(self.version_source, InventoryVersionSource):
            raise TypeError("version_source must be an InventoryVersionSource or None.")
        comparisons = tuple(self.comparisons)
        if any(not isinstance(item, VersionComparisonResult) for item in comparisons):
            raise TypeError("comparisons must contain VersionComparisonResult values.")
        object.__setattr__(self, "comparisons", comparisons)
        _require_text(self.reason_code, "reason_code")
        _require_text(self.explanation, "explanation")


@dataclass(frozen=True)
class ClaimApplicabilityInput:
    claim: ClaimData
    component: InventoryComponentData
    version_scope: ClaimVersionScope
    version_source: InventoryVersionSource | None = None

    def __post_init__(self) -> None:
        # Local import avoids the claim_version_scope -> claim_source_context
        # -> selection_coverage -> claim_evaluation import cycle (same pattern
        # as ClaimEvaluator.evaluate below).
        from security_agent.assessment.claim_version_scope import ClaimVersionScope

        if not isinstance(self.claim, ClaimData):
            raise TypeError("claim must be a ClaimData.")
        if not isinstance(self.component, InventoryComponentData):
            raise TypeError("component must be an InventoryComponentData.")
        if not isinstance(self.version_scope, ClaimVersionScope):
            raise TypeError("version_scope must be a ClaimVersionScope.")
        selected = self.claim.selected_claim
        if (
            self.version_scope.claim_id != selected.claim_id
            or self.version_scope.source_record_id != selected.source_record_id
            or self.version_scope.source_record_revision_id != selected.source_record_revision_id
            or self.version_scope.extraction_id != selected.extraction_id
            or self.version_scope.source_locator != selected.claim.source_locator
        ):
            raise ValueError("version_scope provenance must match the selected Claim.")
        if self.version_source is not None and not isinstance(self.version_source, InventoryVersionSource):
            raise TypeError("version_source must be an InventoryVersionSource or None.")
        if self.version_source is InventoryVersionSource.DISTRIBUTION and self.component.ref.component_type != "operating_system":
            raise ValueError("distribution version source requires an operating_system component.")
        if self.version_source in (InventoryVersionSource.PACKAGE, InventoryVersionSource.UPSTREAM) and self.component.ref.component_type != "nginx":
            raise ValueError("package/upstream version source requires an nginx component.")


@dataclass(frozen=True)
class ClaimApplicabilityResult:
    claim: ClaimData
    component: InventoryComponentRef
    source_record_id: int
    source_record_revision_id: int
    extraction_id: int
    source_locator: str
    product_match: ProductMatchResult | None
    version_evaluation: ClaimVersionEvaluationResult | None
    truth: ApplicabilityTruth
    reason_code: str
    explanation: str
    inventory_presence: InventoryPresence

    def __post_init__(self) -> None:
        if not isinstance(self.claim, ClaimData):
            raise TypeError("claim must be a ClaimData.")
        if not isinstance(self.component, InventoryComponentRef):
            raise TypeError("component must be an InventoryComponentRef.")
        _require_positive_id(self.source_record_id, "source_record_id")
        _require_positive_id(self.source_record_revision_id, "source_record_revision_id")
        _require_positive_id(self.extraction_id, "extraction_id")
        selected = self.claim.selected_claim
        if (
            selected.source_record_id != self.source_record_id
            or selected.source_record_revision_id != self.source_record_revision_id
            or selected.extraction_id != self.extraction_id
        ):
            raise ValueError("applicability provenance must match the selected Claim.")
        _require_text(self.source_locator, "source_locator")
        if self.source_locator != self.claim.selected_claim.claim.source_locator:
            raise ValueError("source_locator must match Claim provenance.")
        if self.product_match is not None and not isinstance(self.product_match, ProductMatchResult):
            raise TypeError("product_match must be a ProductMatchResult or None.")
        if self.version_evaluation is not None and not isinstance(self.version_evaluation, ClaimVersionEvaluationResult):
            raise TypeError("version_evaluation must be ClaimVersionEvaluationResult or None.")
        if not isinstance(self.truth, ApplicabilityTruth):
            raise TypeError("truth must be an ApplicabilityTruth.")
        if not isinstance(self.inventory_presence, InventoryPresence):
            raise TypeError("inventory_presence must be an InventoryPresence.")
        if self.reason_code == "component_explicitly_absent":
            if (
                self.inventory_presence is not InventoryPresence.ABSENT
                or self.truth is not ApplicabilityTruth.FALSE
            ):
                raise ValueError("explicit absence must preserve ABSENT Inventory state.")
        elif self.reason_code == "component_presence_unknown":
            if (
                self.inventory_presence
                not in (InventoryPresence.UNKNOWN, InventoryPresence.MISSING)
                or self.truth is not ApplicabilityTruth.UNKNOWN
            ):
                raise ValueError("unknown component presence must preserve UNKNOWN or MISSING state.")
        elif self.inventory_presence is not InventoryPresence.PRESENT:
            raise ValueError("applicability beyond presence checks requires a PRESENT component.")
        if self.truth is ApplicabilityTruth.TRUE and (
            self.product_match is None
            or self.product_match.outcome is not ProductMatchOutcome.MATCH
            or self.version_evaluation is None
            or self.version_evaluation.outcome is not VersionScopeOutcome.WITHIN_SCOPE
        ):
            raise ValueError("TRUE applicability requires matching identity and in-scope version.")
        if (
            self.product_match is not None
            and self.product_match.outcome is ProductMatchOutcome.NO_MATCH
            and self.truth is not ApplicabilityTruth.FALSE
        ):
            raise ValueError("confirmed identity mismatch must have FALSE applicability.")
        if self.version_evaluation is not None:
            expected_truth = {
                VersionScopeOutcome.WITHIN_SCOPE: ApplicabilityTruth.TRUE,
                VersionScopeOutcome.OUTSIDE_SCOPE: ApplicabilityTruth.FALSE,
                VersionScopeOutcome.UNKNOWN: ApplicabilityTruth.UNKNOWN,
            }[self.version_evaluation.outcome]
            if self.truth is not expected_truth:
                raise ValueError("applicability truth must agree with version scope.")
        _require_text(self.reason_code, "reason_code")
        _require_text(self.explanation, "explanation")

    @property
    def claim_id(self) -> int:
        return self.claim.claim_id


@dataclass(frozen=True)
class ClaimEvaluationInput:
    """Inputs for the final ClaimOutcome operation, after ConditionEvaluator."""

    applicability: ClaimApplicabilityResult
    condition_context: ClaimConditionContextResult
    source_context: ClaimSourceContext

    def __post_init__(self) -> None:
        # Local import avoids the claim_source_context -> selection_coverage
        # -> claim_evaluation import cycle (same pattern as the condition
        # evaluation import below and in ClaimApplicabilityInput).
        from security_agent.assessment.claim_source_context import ClaimSourceContext
        from security_agent.assessment.condition_evaluation import (
            ClaimConditionContextResult,
            ConditionStructure,
        )

        if not isinstance(self.applicability, ClaimApplicabilityResult):
            raise TypeError("applicability must be a ClaimApplicabilityResult.")
        if not isinstance(self.condition_context, ClaimConditionContextResult):
            raise TypeError("condition_context must be a ClaimConditionContextResult.")
        if not isinstance(self.source_context, ClaimSourceContext):
            raise TypeError("source_context must be a ClaimSourceContext.")
        context = self.condition_context
        selected = self.applicability.claim.selected_claim
        if self.source_context.selected_claim != selected:
            raise ValueError("source_context does not match the evaluated Claim.")
        component = self.applicability.component
        if (
            context.claim_id != self.applicability.claim_id
            or context.vulnerability_id != selected.vulnerability_id
            or context.source_record_id != selected.source_record_id
            or context.source_record_revision_id != selected.source_record_revision_id
            or context.extraction_id != selected.extraction_id
            or (context.component_id, context.component_type, context.is_virtual)
            != (component.component_id, component.component_type, component.is_virtual)
            or (
                context.leaf_result is not None
                and context.leaf_result.source_locator != self.applicability.source_locator
            )
        ):
            raise ValueError("condition context must match Claim, component, and provenance.")
        claim_context = self.applicability.claim.selected_claim.claim.configuration_context
        if context.configuration_index is not None and claim_context.get("configuration_index") != context.configuration_index:
            raise ValueError("configuration context must match the selected Claim logical context.")
        leaf = context.leaf_result
        if leaf is not None and (
            leaf.claim_id != self.applicability.claim_id
            or leaf.source_locator != self.applicability.source_locator
        ):
            raise ValueError("condition context leaf must match the selected Claim locator.")
        if context.structure is ConditionStructure.CONDITION_FREE:
            if context.declaration is None:
                raise ValueError(
                    "A condition-free condition context requires its declaration."
                )
            if context.declaration.key != (
                self.source_context.source_code,
                self.source_context.extractor_code,
                self.source_context.extractor_version,
            ):
                raise ValueError(
                    "Condition declaration triple does not match the evaluated Claim."
                )
        elif context.declaration is not None:
            raise ValueError(
                "A source-tree condition context must not carry a declaration."
            )


@dataclass(frozen=True)
class ClaimEvaluationResult:
    claim_id: int
    component_id: int | None
    component_type: str
    component_is_virtual: bool
    outcome: ClaimOutcome
    decision_basis: ClaimDecisionBasis
    inventory_presence: InventoryPresence | None
    applicability: ClaimApplicabilityResult
    condition_context: ClaimConditionContextResult
    reason_code: str
    explanation: str

    def __post_init__(self) -> None:
        from security_agent.assessment.condition_evaluation import ClaimConditionContextResult

        _require_positive_id(self.claim_id, "claim_id")
        if not isinstance(self.outcome, ClaimOutcome):
            raise TypeError("outcome must be a ClaimOutcome.")
        if not isinstance(self.decision_basis, ClaimDecisionBasis):
            raise TypeError("decision_basis must be a ClaimDecisionBasis.")
        if self.inventory_presence is not None and not isinstance(
            self.inventory_presence, InventoryPresence
        ):
            raise TypeError("inventory_presence must be an InventoryPresence or None.")
        if self.decision_basis is ClaimDecisionBasis.INVENTORY_STATE:
            if self.inventory_presence is None:
                raise ValueError("INVENTORY_STATE decisions require inventory_presence.")
            expected_outcome = {
                InventoryPresence.ABSENT: ClaimOutcome.NOT_AFFECTED,
                InventoryPresence.UNKNOWN: ClaimOutcome.UNKNOWN,
                InventoryPresence.MISSING: ClaimOutcome.UNKNOWN,
            }.get(self.inventory_presence)
            if expected_outcome is None or self.outcome is not expected_outcome:
                raise ValueError("outcome must agree with the preserved Inventory state.")
        elif self.inventory_presence is not None:
            raise ValueError("inventory_presence is only set for INVENTORY_STATE decisions.")
        if (
            self.decision_basis is ClaimDecisionBasis.SOURCE_APPLICABILITY_ASSERTION
            and self.outcome is not ClaimOutcome.AFFECTED
        ):
            raise ValueError("source applicability assertion basis requires AFFECTED outcome.")
        if (
            self.decision_basis is ClaimDecisionBasis.CLAIM_NOT_APPLICABLE
            and self.outcome is not ClaimOutcome.NOT_APPLICABLE
        ):
            raise ValueError("claim non-applicability basis requires NOT_APPLICABLE outcome.")
        if (
            self.decision_basis is ClaimDecisionBasis.INSUFFICIENT_EVIDENCE
            and self.outcome not in (ClaimOutcome.UNKNOWN, ClaimOutcome.NEEDS_REVIEW)
        ):
            raise ValueError("insufficient evidence basis requires UNKNOWN or NEEDS_REVIEW outcome.")
        if not isinstance(self.applicability, ClaimApplicabilityResult):
            raise TypeError("applicability must be a ClaimApplicabilityResult.")
        inventory_reason = self.applicability.reason_code in (
            "component_explicitly_absent",
            "component_presence_unknown",
        )
        if self.decision_basis is ClaimDecisionBasis.INVENTORY_STATE:
            if (
                not inventory_reason
                or self.inventory_presence is not self.applicability.inventory_presence
            ):
                raise ValueError("Inventory decision basis must match applicability presence evidence.")
        elif inventory_reason:
            raise ValueError("Inventory-derived applicability must use INVENTORY_STATE basis.")
        if self.claim_id != self.applicability.claim_id:
            raise ValueError("claim_id must match applicability claim.")
        component = self.applicability.component
        if (self.component_id, self.component_type, self.component_is_virtual) != (
            component.component_id, component.component_type, component.is_virtual
        ):
            raise ValueError("result component reference must match applicability component.")
        if not isinstance(self.condition_context, ClaimConditionContextResult):
            raise TypeError("condition_context must be a ClaimConditionContextResult.")
        selected = self.applicability.claim.selected_claim
        component = self.applicability.component
        context = self.condition_context
        if (
            context.claim_id != self.claim_id
            or context.vulnerability_id != selected.vulnerability_id
            or context.source_record_id != selected.source_record_id
            or context.source_record_revision_id != selected.source_record_revision_id
            or context.extraction_id != selected.extraction_id
            or (context.component_id, context.component_type, context.is_virtual)
            != (component.component_id, component.component_type, component.is_virtual)
        ):
            raise ValueError("condition context provenance/component must match the result Claim.")
        _require_text(self.reason_code, "reason_code")
        _require_text(self.explanation, "explanation")


class ClaimApplicabilityEvaluator:
    """Resolve product identity and version scope for one Claim/component pair."""

    def __init__(self, product_matcher: ProductMatcher, version_comparators: VersionComparatorRegistry) -> None:
        if not isinstance(product_matcher, ProductMatcher):
            raise TypeError("product_matcher must be a ProductMatcher.")
        if not isinstance(version_comparators, VersionComparatorRegistry):
            raise TypeError("version_comparators must be a VersionComparatorRegistry.")
        self._product_matcher = product_matcher
        self._version_comparators = version_comparators

    def evaluate(self, data: ClaimApplicabilityInput) -> ClaimApplicabilityResult:
        if not isinstance(data, ClaimApplicabilityInput):
            raise TypeError("data must be a ClaimApplicabilityInput.")
        selected = data.claim.selected_claim
        common = dict(
            claim=data.claim,
            component=data.component.ref,
            inventory_presence=data.component.presence,
            source_record_id=selected.source_record_id,
            source_record_revision_id=selected.source_record_revision_id,
            extraction_id=selected.extraction_id,
            source_locator=selected.claim.source_locator,
        )
        # Presence is checked before identity and versions.
        if data.component.presence is InventoryPresence.ABSENT:
            return ClaimApplicabilityResult(
                **common, product_match=None, version_evaluation=None,
                truth=ApplicabilityTruth.FALSE, reason_code="component_explicitly_absent",
                explanation="Inventory explicitly records this component as absent.",
            )
        if data.component.presence is not InventoryPresence.PRESENT:
            return ClaimApplicabilityResult(
                **common, product_match=None, version_evaluation=None,
                truth=ApplicabilityTruth.UNKNOWN, reason_code="component_presence_unknown",
                explanation="Inventory does not establish that the component is present.",
            )

        match = self._product_matcher.match(data.component.identity, data.claim.identity)
        if match.outcome is ProductMatchOutcome.NO_MATCH:
            return ClaimApplicabilityResult(
                **common, product_match=match, version_evaluation=None,
                truth=ApplicabilityTruth.FALSE, reason_code="product_identity_mismatch",
                explanation=match.explanation,
            )
        if match.outcome is ProductMatchOutcome.AMBIGUOUS:
            truth = (
                ApplicabilityTruth.NEEDS_REVIEW
                if match.reason_code is ProductMatchReason.AMBIGUOUS_CONFLICTING_IDENTIFIERS
                else ApplicabilityTruth.UNKNOWN
            )
            return ClaimApplicabilityResult(
                **common, product_match=match, version_evaluation=None,
                truth=truth, reason_code="product_identity_ambiguous",
                explanation=match.explanation,
            )

        draft = selected.claim
        if draft.parser_status is not ClaimParserStatus.PARSED:
            return ClaimApplicabilityResult(
                **common, product_match=match, version_evaluation=None,
                truth=ApplicabilityTruth.UNKNOWN, reason_code="claim_parser_status_not_parsed",
                explanation="Claim parser status is {}.".format(draft.parser_status.value),
            )
        version_result = self._evaluate_version_scope(data)
        truth = {
            VersionScopeOutcome.WITHIN_SCOPE: ApplicabilityTruth.TRUE,
            VersionScopeOutcome.OUTSIDE_SCOPE: ApplicabilityTruth.FALSE,
            VersionScopeOutcome.UNKNOWN: ApplicabilityTruth.UNKNOWN,
        }[version_result.outcome]
        return ClaimApplicabilityResult(
            **common, product_match=match, version_evaluation=version_result,
            truth=truth, reason_code=version_result.reason_code,
            explanation=version_result.explanation,
        )

    def _evaluate_version_scope(self, data: ClaimApplicabilityInput) -> ClaimVersionEvaluationResult:
        # Local import avoids the claim_version_scope -> claim_source_context
        # -> selection_coverage -> claim_evaluation import cycle (same pattern
        # as ClaimApplicabilityInput.__post_init__ and ClaimEvaluator.evaluate).
        from security_agent.assessment.claim_version_scope import ScopeKind

        scope = data.version_scope
        version = data.component.version_for(data.version_source)
        source = data.version_source
        # UNSPECIFIED and UNSUPPORTED scopes are resolved before the Inventory
        # version is considered; the scope reason code is authoritative and no
        # version comparison is performed.
        if scope.kind is ScopeKind.UNSPECIFIED:
            return _version_unknown(
                version, source, scope.reason_code,
                "The Claim provides no interpretable version assertion.",
            )
        if scope.kind is ScopeKind.UNSUPPORTED:
            return _version_unknown(
                version, source, scope.reason_code,
                "The Claim version assertion cannot be interpreted.",
            )
        # POINT and RANGE scopes are the interpreted kinds: they require an
        # Inventory version and a confirmed matching version scheme.
        if version is None:
            return _version_unknown(version, source, "inventory_version_missing", "No version value was selected from this component.")
        if version.scheme != scope.version_scheme:
            return _version_unknown(version, source, "version_schemes_incompatible", "Inventory and Claim versions do not use the same confirmed scheme.")
        if scope.kind is ScopeKind.POINT:
            comparison = self._version_comparators.compare(version, VersionValue(scope.point_version, scope.version_scheme))
            if comparison.outcome is VersionComparisonOutcome.UNSUPPORTED:
                return _version_unknown(version, source, "version_point_comparison_unsupported", comparison.explanation, (comparison,))
            if comparison.outcome is VersionComparisonOutcome.EQUAL:
                return ClaimVersionEvaluationResult(
                    VersionScopeOutcome.WITHIN_SCOPE, version, source, (comparison,),
                    "inventory_version_within_claim_scope",
                    "Inventory version equals the Claim point version.",
                )
            return ClaimVersionEvaluationResult(
                VersionScopeOutcome.OUTSIDE_SCOPE, version, source, (comparison,),
                "inventory_version_outside_claim_bounds",
                "Inventory version differs from the Claim point version.",
            )
        comparisons: list[VersionComparisonResult] = []
        for boundary, inclusive, lower in (
            (scope.lower_bound, scope.lower_inclusive, True),
            (scope.upper_bound, scope.upper_inclusive, False),
        ):
            if boundary is None:
                continue
            comparison = self._version_comparators.compare(version, VersionValue(boundary, scope.version_scheme))
            comparisons.append(comparison)
            if comparison.outcome is VersionComparisonOutcome.UNSUPPORTED:
                return _version_unknown(version, source, "version_boundary_comparison_unsupported", comparison.explanation, tuple(comparisons))
            outside = (
                comparison.outcome is VersionComparisonOutcome.LESS
                or (comparison.outcome is VersionComparisonOutcome.EQUAL and not inclusive)
                if lower
                else comparison.outcome is VersionComparisonOutcome.GREATER
                or (comparison.outcome is VersionComparisonOutcome.EQUAL and not inclusive)
            )
            if outside:
                return ClaimVersionEvaluationResult(
                    VersionScopeOutcome.OUTSIDE_SCOPE, version, source, tuple(comparisons),
                    "inventory_version_outside_claim_bounds",
                    "Inventory version is outside a confirmed Claim boundary.",
                )
        return ClaimVersionEvaluationResult(
            VersionScopeOutcome.WITHIN_SCOPE, version, source, tuple(comparisons),
            "inventory_version_within_claim_scope",
            "Inventory version satisfies all confirmed Claim boundaries.",
        )


class ClaimEvaluator:
    """Apply the Claim outcome policy to one evaluator-produced logical context."""

    def evaluate(self, data: ClaimEvaluationInput) -> ClaimEvaluationResult:
        from security_agent.assessment.condition_evaluation import (
            ConditionStructure,
            ConditionTruth,
        )

        if not isinstance(data, ClaimEvaluationInput):
            raise TypeError("data must be a ClaimEvaluationInput.")
        applicability = data.applicability
        draft = applicability.claim.selected_claim.claim
        context = data.condition_context
        # Provenance and component identity were validated by the input DTO.
        if applicability.reason_code == "component_explicitly_absent":
            return _claim_result(
                data, ClaimOutcome.NOT_AFFECTED, ClaimDecisionBasis.INVENTORY_STATE,
                applicability.reason_code, applicability.explanation,
                inventory_presence=applicability.inventory_presence,
            )
        if context.leaf_result is not None and context.leaf_result.mapping_reason != "exact_source_locator":
            return _claim_result(data, ClaimOutcome.UNKNOWN, ClaimDecisionBasis.INSUFFICIENT_EVIDENCE, "claim_leaf_mapping_unconfirmed", "The Revision leaf could not be confirmed against the persisted Claim.")
        if applicability.truth is ApplicabilityTruth.NEEDS_REVIEW:
            return _claim_result(data, ClaimOutcome.NEEDS_REVIEW, ClaimDecisionBasis.INSUFFICIENT_EVIDENCE, "product_identity_conflict", applicability.explanation)
        if applicability.truth is ApplicabilityTruth.FALSE:
            return _claim_result(data, ClaimOutcome.NOT_APPLICABLE, ClaimDecisionBasis.CLAIM_NOT_APPLICABLE, applicability.reason_code, applicability.explanation)
        if applicability.truth is ApplicabilityTruth.UNKNOWN:
            if applicability.reason_code == "component_presence_unknown":
                return _claim_result(
                    data, ClaimOutcome.UNKNOWN, ClaimDecisionBasis.INVENTORY_STATE,
                    applicability.reason_code, applicability.explanation,
                    inventory_presence=applicability.inventory_presence,
                )
            return _claim_result(data, ClaimOutcome.UNKNOWN, ClaimDecisionBasis.INSUFFICIENT_EVIDENCE, applicability.reason_code, applicability.explanation)
        if (
            context.leaf_result is None
            and context.structure is not ConditionStructure.CONDITION_FREE
        ):
            return _claim_result(data, ClaimOutcome.UNKNOWN, ClaimDecisionBasis.INSUFFICIENT_EVIDENCE, "claim_condition_leaf_missing", "The source condition result for this Claim is unavailable.")
        if context.claim_context_truth is ConditionTruth.NEEDS_REVIEW:
            return _claim_result(data, ClaimOutcome.NEEDS_REVIEW, ClaimDecisionBasis.INSUFFICIENT_EVIDENCE, "required_source_condition_conflict", "A required source condition contains a confirmed conflict.")
        if context.claim_context_truth is ConditionTruth.FALSE:
            return _claim_result(data, ClaimOutcome.NOT_APPLICABLE, ClaimDecisionBasis.CLAIM_NOT_APPLICABLE, "required_source_condition_false", "A condition required for this Claim is false.")
        if context.claim_context_truth is ConditionTruth.UNKNOWN:
            return _claim_result(data, ClaimOutcome.UNKNOWN, ClaimDecisionBasis.INSUFFICIENT_EVIDENCE, "required_source_condition_unknown", "A required source condition could not be evaluated.")
        if draft.vulnerable is False:
            return _claim_result(data, ClaimOutcome.UNKNOWN, ClaimDecisionBasis.INSUFFICIENT_EVIDENCE, "claim_is_non_vulnerable_condition", "The CPE match is marked non-vulnerable and cannot establish impact by itself.")
        if draft.vulnerable is None:
            return _claim_result(data, ClaimOutcome.UNKNOWN, ClaimDecisionBasis.INSUFFICIENT_EVIDENCE, "claim_vulnerability_unspecified", "The source does not explicitly mark this Claim as vulnerable.")
        return _claim_result(data, ClaimOutcome.AFFECTED, ClaimDecisionBasis.SOURCE_APPLICABILITY_ASSERTION, "product_version_and_conditions_match", "Product identity, version scope, and required source conditions match.")


def _claim_result(
    data: ClaimEvaluationInput,
    outcome: ClaimOutcome,
    decision_basis: ClaimDecisionBasis,
    code: str,
    explanation: str,
    *,
    inventory_presence: InventoryPresence | None = None,
) -> ClaimEvaluationResult:
    ref = data.applicability.component
    return ClaimEvaluationResult(
        claim_id=data.applicability.claim_id,
        component_id=ref.component_id,
        component_type=ref.component_type,
        component_is_virtual=ref.is_virtual,
        outcome=outcome,
        decision_basis=decision_basis,
        inventory_presence=inventory_presence,
        applicability=data.applicability,
        condition_context=data.condition_context,
        reason_code=code,
        explanation=explanation,
    )


def _version_unknown(version, source, code, explanation, comparisons=()):
    return ClaimVersionEvaluationResult(VersionScopeOutcome.UNKNOWN, version, source, tuple(comparisons), code, explanation)


def _require_positive_id(value: object, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise ValueError("{} must be a positive integer.".format(name))


def _require_index(value: object, name: str) -> None:
    if type(value) is not int or value < 0:
        raise ValueError("{} must be a non-negative integer.".format(name))


def _require_text(value: object, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be non-empty text.".format(name))
