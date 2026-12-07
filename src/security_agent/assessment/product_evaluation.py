"""Deterministic, conservative aggregation of Claim evaluations for one component."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from security_agent.assessment.claim_evaluation import (
    ClaimDecisionBasis, ClaimEvaluationResult, ClaimOutcome, InventoryComponentRef,
    ProductMatchOutcome,
)
from security_agent.assessment.claim_source_context import ClaimSourceContext
from security_agent.assessment.claim_version_scope import ClaimVersionScope
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole, SelectionCoverage,
)
from security_agent.assessment.version_scope_compatibility import (
    VersionScopeCompatibility, VersionScopeCompatibilityRegistry,
    VersionScopeCompatibilityResult,
)


class ProductEvaluationStatus(StrEnum):
    AFFECTED = "AFFECTED"
    NOT_AFFECTED = "NOT_AFFECTED"
    UNKNOWN = "UNKNOWN"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class ProductRelevance(StrEnum):
    RELEVANT = "relevant"
    OTHER_PRODUCT = "other_product"
    AMBIGUOUS = "ambiguous"


@dataclass(frozen=True)
class ProductEvaluationInput:
    vulnerability_id: int
    inventory_snapshot_id: int
    component: InventoryComponentRef
    claim_results: tuple[ClaimEvaluationResult, ...]
    source_contexts: tuple[ClaimSourceContext, ...]
    version_scopes: tuple[ClaimVersionScope, ...]
    selection_coverage: SelectionCoverage
    assessment_policy_version: str

    def __post_init__(self) -> None:
        _positive(self.vulnerability_id, "vulnerability_id")
        _positive(self.inventory_snapshot_id, "inventory_snapshot_id")
        if not isinstance(self.component, InventoryComponentRef): raise TypeError("component must be InventoryComponentRef.")
        if self.component.inventory_snapshot_id != self.inventory_snapshot_id:
            raise ValueError("component InventorySnapshot does not match input inventory_snapshot_id.")
        for attr, expected in (("claim_results", ClaimEvaluationResult), ("source_contexts", ClaimSourceContext), ("version_scopes", ClaimVersionScope)):
            values = tuple(getattr(self, attr))
            if any(not isinstance(item, expected) for item in values): raise TypeError("{} contains invalid values.".format(attr))
            object.__setattr__(self, attr, values)
        if not isinstance(self.selection_coverage, SelectionCoverage): raise TypeError("selection_coverage must be SelectionCoverage.")
        _text(self.assessment_policy_version, "assessment_policy_version")
        if self.selection_coverage.vulnerability_id != self.vulnerability_id or self.selection_coverage.assessment_policy_version != self.assessment_policy_version:
            raise ValueError("SelectionCoverage vulnerability/policy must match input.")
        result_ids = [r.claim_id for r in self.claim_results]
        context_ids = [c.claim_id for c in self.source_contexts]
        scope_ids = [s.claim_id for s in self.version_scopes]
        if len(result_ids) != len(set(result_ids)): raise ValueError("ClaimEvaluationResult IDs must be unique.")
        if len(context_ids) != len(set(context_ids)) or len(scope_ids) != len(set(scope_ids)): raise ValueError("source contexts and version scopes must have unique Claim IDs.")
        if set(result_ids) != set(context_ids) or set(result_ids) != set(scope_ids): raise ValueError("Every evaluated Claim requires exactly one source context and scope.")
        contexts = {c.claim_id: c for c in self.source_contexts}
        scopes = {s.claim_id: s for s in self.version_scopes}
        for result in self.claim_results:
            selected = result.applicability.claim.selected_claim
            if selected.vulnerability_id != self.vulnerability_id: raise ValueError("Claim result belongs to another Vulnerability.")
            if (result.component_id, result.component_type, result.component_is_virtual) != (self.component.component_id, self.component.component_type, self.component.is_virtual): raise ValueError("Claim result belongs to another Inventory component.")
            context, scope = contexts[result.claim_id], scopes[result.claim_id]
            provenance = (selected.source_record_id, selected.source_record_revision_id, selected.extraction_id)
            if context.selected_claim != selected or (context.source_record_id, context.source_record_revision_id, context.extraction_id) != provenance: raise ValueError("ClaimSourceContext provenance does not match result.")
            if (scope.source_record_id, scope.source_record_revision_id, scope.extraction_id, scope.extractor_code, scope.extractor_version, scope.source_code) != (selected.source_record_id, selected.source_record_revision_id, selected.extraction_id, context.extractor_code, context.extractor_version, context.source_code): raise ValueError("ClaimVersionScope provenance does not match source context and exact SelectionCoverage expectation.")
            if scope.policy_version != self.assessment_policy_version: raise ValueError("ClaimVersionScope policy version does not match input.")
            matching_entries = [
                entry for entry in self.selection_coverage.entries
                if selected in entry.selected_claims
            ]
            if len(matching_entries) != 1:
                raise ValueError("each Claim must match exactly one SelectionCoverage entry.")
            expectation = matching_entries[0].expectation
            expected_provenance = (
                expectation.source_record_id,
                expectation.source_code,
                expectation.latest_revision_id,
                expectation.latest_revision_number,
                matching_entries[0].selected_extraction_id,
                expectation.extractor_code,
                expectation.extractor_version,
                expectation.semantic_role,
            )
            actual_provenance = (
                context.source_record_id,
                context.source_code,
                context.source_record_revision_id,
                context.revision_number,
                context.extraction_id,
                context.extractor_code,
                context.extractor_version,
                context.semantic_role,
            )
            claim_provenance = (
                selected.source_record_id,
                selected.source_record_revision_id,
                selected.extraction_id,
            )
            expectation_claim_provenance = (
                expectation.source_record_id,
                expectation.latest_revision_id,
                matching_entries[0].selected_extraction_id,
            )
            if expected_provenance != actual_provenance or claim_provenance != expectation_claim_provenance:
                raise ValueError("Claim provenance does not match its exact SelectionCoverage expectation.")
            if scope.source_locator != selected.claim.source_locator:
                raise ValueError("ClaimVersionScope source_locator must match the selected Claim.")
        presences = {result.applicability.inventory_presence for result in self.claim_results}
        if len(presences) > 1: raise ValueError("all Claim results must use the same Inventory presence state.")
        covered = {claim.claim_id: claim for claim in self.selection_coverage.selected_claims}
        if len(covered) != len(self.selection_coverage.selected_claims): raise ValueError("SelectionCoverage contains duplicate Claim IDs.")
        if set(result_ids) != set(covered): raise ValueError("Claim results must cover every current selected Claim exactly once.")
        for claim_id, context in contexts.items():
            if covered[claim_id] != context.selected_claim:
                raise ValueError("ClaimSourceContext must match the exact selected coverage Claim.")
            entries = [entry for entry in self.selection_coverage.entries if claim_id in {item.claim_id for item in entry.selected_claims}]
            if len(entries) != 1 or entries[0].expectation.semantic_role is not context.semantic_role:
                raise ValueError("ClaimSourceContext role must match its exact coverage expectation.")


@dataclass(frozen=True)
class ClaimDisposition:
    claim_id: int
    relevance: ProductRelevance
    semantic_role: ClaimSemanticRole
    claim_outcome: ClaimOutcome
    decision_basis: ClaimDecisionBasis
    contributes: bool
    reason_code: str
    explanation: str
    version_scope: ClaimVersionScope
    evaluation: ClaimEvaluationResult

    def __post_init__(self) -> None:
        _positive(self.claim_id, "claim_id")
        if not isinstance(self.relevance, ProductRelevance) or not isinstance(self.semantic_role, ClaimSemanticRole): raise TypeError("invalid Claim disposition classifications.")
        if not isinstance(self.claim_outcome, ClaimOutcome) or not isinstance(self.decision_basis, ClaimDecisionBasis): raise TypeError("invalid Claim decision values.")
        if type(self.contributes) is not bool: raise TypeError("contributes must be bool.")
        if not isinstance(self.version_scope, ClaimVersionScope) or not isinstance(self.evaluation, ClaimEvaluationResult): raise TypeError("disposition must retain its scope and evaluation.")
        _text(self.reason_code, "reason_code"); _text(self.explanation, "explanation")
        if self.claim_id != self.evaluation.claim_id or self.claim_id != self.version_scope.claim_id: raise ValueError("disposition Claim IDs must agree.")


@dataclass(frozen=True)
class ClaimPairInteraction:
    claim_id_left: int
    claim_id_right: int
    identity_relationship: ProductRelevance
    version_compatibility: VersionScopeCompatibilityResult
    configuration_relationship: str
    logical_relationship: str
    classification: str
    reason_code: str
    explanation: str

    def __post_init__(self) -> None:
        _positive(self.claim_id_left, "claim_id_left"); _positive(self.claim_id_right, "claim_id_right")
        if self.claim_id_left >= self.claim_id_right: raise ValueError("pair Claim IDs must be sorted and distinct.")
        if not isinstance(self.identity_relationship, ProductRelevance): raise TypeError("identity_relationship must be ProductRelevance.")
        if not isinstance(self.version_compatibility, VersionScopeCompatibilityResult): raise TypeError("version_compatibility must be typed.")
        if (self.version_compatibility.left_claim_id, self.version_compatibility.right_claim_id) != (self.claim_id_left, self.claim_id_right): raise ValueError("version compatibility provenance must match the pair.")
        for name in ("configuration_relationship", "logical_relationship", "classification", "reason_code", "explanation"):
            _text(getattr(self, name), name)


@dataclass(frozen=True)
class ProductCoverageSummary:
    coverage_complete: bool
    has_current_claims: bool
    significant_applicability_gap: bool
    entry_count: int

    def __post_init__(self) -> None:
        if any(type(value) is not bool for value in (self.coverage_complete, self.has_current_claims, self.significant_applicability_gap)): raise TypeError("coverage flags must be bool.")
        if type(self.entry_count) is not int or self.entry_count < 0: raise ValueError("entry_count must be non-negative.")


@dataclass(frozen=True)
class ProductEvaluationResult:
    vulnerability_id: int
    component: InventoryComponentRef
    status: ProductEvaluationStatus
    claim_dispositions: tuple[ClaimDisposition, ...]
    pairwise_interactions: tuple[ClaimPairInteraction, ...]
    selection_coverage: SelectionCoverage
    reason_codes: tuple[str, ...]
    explanation: str
    assessment_policy_version: str

    def __post_init__(self) -> None:
        _positive(self.vulnerability_id, "vulnerability_id")
        if not isinstance(self.component, InventoryComponentRef) or not isinstance(self.status, ProductEvaluationStatus): raise TypeError("invalid ProductEvaluationResult identity/status.")
        if not isinstance(self.selection_coverage, SelectionCoverage): raise TypeError("selection_coverage must be SelectionCoverage.")
        if self.selection_coverage.vulnerability_id != self.vulnerability_id:
            raise ValueError("SelectionCoverage Vulnerability must match ProductEvaluationResult.")
        if self.selection_coverage.assessment_policy_version != self.assessment_policy_version:
            raise ValueError("SelectionCoverage policy version must match ProductEvaluationResult.")
        dispositions = tuple(self.claim_dispositions); interactions = tuple(self.pairwise_interactions); codes = tuple(self.reason_codes)
        if any(not isinstance(d, ClaimDisposition) for d in dispositions) or any(not isinstance(i, ClaimPairInteraction) for i in interactions): raise TypeError("result collections contain invalid values.")
        if len({d.claim_id for d in dispositions}) != len(dispositions): raise ValueError("Claim dispositions must be unique.")
        if tuple(sorted(dispositions, key=lambda d: d.claim_id)) != dispositions: raise ValueError("Claim dispositions must be sorted.")
        if tuple(sorted(interactions, key=lambda i: (i.claim_id_left, i.claim_id_right))) != interactions: raise ValueError("pairwise interactions must be sorted.")
        if any(not isinstance(code, str) or not code.strip() for code in codes) or codes != tuple(sorted(set(codes))): raise ValueError("reason_codes must be sorted unique non-empty strings.")
        object.__setattr__(self, "claim_dispositions", dispositions); object.__setattr__(self, "pairwise_interactions", interactions); object.__setattr__(self, "reason_codes", codes)
        _text(self.explanation, "explanation"); _text(self.assessment_policy_version, "assessment_policy_version")

    @property
    def coverage_summary(self) -> ProductCoverageSummary:
        """Return the summary derived from the exact SelectionCoverage used."""
        coverage = self.selection_coverage
        return ProductCoverageSummary(
            coverage.coverage_complete,
            coverage.has_current_claims,
            coverage.significant_applicability_gap,
            len(coverage.entries),
        )


class ProductEvaluator:
    def __init__(self, scope_compatibility: VersionScopeCompatibilityRegistry) -> None:
        if not isinstance(scope_compatibility, VersionScopeCompatibilityRegistry): raise TypeError("scope_compatibility must be VersionScopeCompatibilityRegistry.")
        self._scope_compatibility = scope_compatibility

    def evaluate(self, data: ProductEvaluationInput) -> ProductEvaluationResult:
        if not isinstance(data, ProductEvaluationInput): raise TypeError("data must be ProductEvaluationInput.")
        contexts = {c.claim_id: c for c in data.source_contexts}
        scopes = {s.claim_id: s for s in data.version_scopes}
        dispositions = []
        for result in data.claim_results:
            context = contexts[result.claim_id]
            match = result.applicability.product_match
            if result.decision_basis is ClaimDecisionBasis.INVENTORY_STATE:
                relevance, contributes, reason = ProductRelevance.RELEVANT, context.semantic_role is ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION, "inventory_presence_fact"
            elif match is not None and match.outcome is ProductMatchOutcome.NO_MATCH:
                relevance, contributes, reason = ProductRelevance.OTHER_PRODUCT, False, "confirmed_other_product"
            elif match is not None and match.outcome is ProductMatchOutcome.MATCH:
                relevance, contributes, reason = ProductRelevance.RELEVANT, context.semantic_role is ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION, "product_identity_matched"
            else:
                relevance, contributes, reason = ProductRelevance.AMBIGUOUS, context.potentially_significant, "product_identity_ambiguous"
            if context.semantic_role is ClaimSemanticRole.CONTEXTUAL_EVIDENCE:
                contributes = False
                reason = "contextual_evidence_not_applicability_vote"
            elif context.semantic_role is ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION:
                contributes = False
                reason = "unsupported_applicability_assertion"
            elif result.outcome is ClaimOutcome.NOT_APPLICABLE and result.decision_basis is ClaimDecisionBasis.CLAIM_NOT_APPLICABLE:
                contributes = False
                reason = "claim_not_applicable_not_a_negative_vote"
            dispositions.append(ClaimDisposition(result.claim_id, relevance, context.semantic_role, result.outcome, result.decision_basis, contributes, reason, result.explanation, scopes[result.claim_id], result))
        dispositions.sort(key=lambda d: d.claim_id)
        interactions = self._interactions(dispositions)
        coverage = data.selection_coverage
        status, reasons = _aggregate(dispositions, interactions, coverage)
        return ProductEvaluationResult(
            vulnerability_id=data.vulnerability_id,
            component=data.component,
            status=status,
            claim_dispositions=tuple(dispositions),
            pairwise_interactions=tuple(interactions),
            selection_coverage=coverage,
            reason_codes=tuple(sorted(set(reasons))),
            explanation=_explain(status, reasons),
            assessment_policy_version=data.assessment_policy_version,
        )

    def _interactions(self, dispositions):
        result = []
        relevant = [d for d in dispositions if d.relevance is not ProductRelevance.OTHER_PRODUCT and d.semantic_role is not ClaimSemanticRole.CONTEXTUAL_EVIDENCE]
        for index, left in enumerate(relevant):
            for right in relevant[index + 1:]:
                compatibility = self._scope_compatibility.compare(left.version_scope, right.version_scope)
                opposite = _is_positive(left) != _is_positive(right) and _is_decisive(left) and _is_decisive(right)
                classification, code = _classify_pair(
                    opposing=opposite,
                    identities_confirmed=(left.relevance is ProductRelevance.RELEVANT and right.relevance is ProductRelevance.RELEVANT),
                    compatibility=compatibility.compatibility,
                    conditions_confirmed=False,
                )
                result.append(ClaimPairInteraction(left.claim_id, right.claim_id, ProductRelevance.RELEVANT if left.relevance is right.relevance is ProductRelevance.RELEVANT else ProductRelevance.AMBIGUOUS, compatibility, "unknown", "unknown", classification, code, "Claims have opposing outcomes; configuration/logical relationship is not inferred."))
        return result


def _aggregate(dispositions, interactions, coverage):
    reasons = []
    if not coverage.has_current_claims: return ProductEvaluationStatus.UNKNOWN, ["no_current_claims"]
    relevant = [d for d in dispositions if d.relevance is not ProductRelevance.OTHER_PRODUCT and d.semantic_role is not ClaimSemanticRole.CONTEXTUAL_EVIDENCE]
    if any(d.semantic_role is ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION for d in relevant): return ProductEvaluationStatus.UNKNOWN, ["unsupported_applicability_assertion"]
    if any(d.claim_outcome is ClaimOutcome.NEEDS_REVIEW for d in relevant if d.semantic_role is ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION): return ProductEvaluationStatus.NEEDS_REVIEW, ["claim_needs_review"]
    if any(d.relevance is ProductRelevance.AMBIGUOUS and d.semantic_role is not ClaimSemanticRole.CONTEXTUAL_EVIDENCE for d in dispositions): return ProductEvaluationStatus.UNKNOWN, ["ambiguous_product_identity"]
    if any(i.classification == "review_conflict" for i in interactions): return ProductEvaluationStatus.NEEDS_REVIEW, ["opposite_results_overlapping_scopes"]
    if any(i.classification in ("unresolved_disjoint_opposition", "unresolved_compatibility") for i in interactions): return ProductEvaluationStatus.UNKNOWN, [i.reason_code for i in interactions]
    if coverage.significant_applicability_gap: return ProductEvaluationStatus.UNKNOWN, ["significant_applicability_gap"]
    applicable = [d for d in relevant if d.semantic_role is ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION]
    if any(d.claim_outcome is ClaimOutcome.NEEDS_REVIEW for d in applicable): return ProductEvaluationStatus.NEEDS_REVIEW, ["claim_needs_review"]
    if any(d.claim_outcome is ClaimOutcome.AFFECTED for d in applicable):
        if any(d.claim_outcome in (ClaimOutcome.UNKNOWN, ClaimOutcome.NEEDS_REVIEW) for d in applicable): return ProductEvaluationStatus.UNKNOWN, ["affected_with_material_unknown"]
        return ProductEvaluationStatus.AFFECTED, ["applicability_assertion_affected"]
    if any(d.claim_outcome is ClaimOutcome.UNKNOWN for d in applicable): return ProductEvaluationStatus.UNKNOWN, ["claim_outcome_unknown"]
    if applicable and all(d.claim_outcome in (ClaimOutcome.NOT_AFFECTED, ClaimOutcome.NOT_APPLICABLE) for d in applicable) and coverage.coverage_complete:
        return ProductEvaluationStatus.NOT_AFFECTED, ["complete_negative_coverage"]
    if relevant and all(d.claim_outcome is ClaimOutcome.NOT_APPLICABLE for d in relevant) and coverage.coverage_complete:
        return ProductEvaluationStatus.NOT_AFFECTED, ["all_current_claims_not_applicable"]
    return ProductEvaluationStatus.UNKNOWN, ["insufficient_applicability_evidence"]


def _is_positive(d): return d.claim_outcome is ClaimOutcome.AFFECTED
def _is_decisive(d): return d.claim_outcome in (ClaimOutcome.AFFECTED, ClaimOutcome.NOT_AFFECTED)


def _classify_pair(*, opposing: bool, identities_confirmed: bool,
                   compatibility: VersionScopeCompatibility,
                   conditions_confirmed: bool) -> tuple[str, str]:
    """Classify normalized pair facts; public DTO invariants remain untouched."""
    if type(opposing) is not bool or type(identities_confirmed) is not bool or type(conditions_confirmed) is not bool:
        raise TypeError("pair classification flags must be bools.")
    if not isinstance(compatibility, VersionScopeCompatibility):
        raise TypeError("compatibility must be a VersionScopeCompatibility.")
    if not opposing:
        return "same_or_non_decisive_outcomes", "claim_outcomes_not_opposed"
    if not identities_confirmed:
        return "unresolved_identity", "opposing_claim_identity_ambiguous"
    if compatibility is VersionScopeCompatibility.DISJOINT:
        return "unresolved_disjoint_opposition", "opposite_results_disjoint_scopes"
    if compatibility is VersionScopeCompatibility.OVERLAP and conditions_confirmed:
        return "review_conflict", "opposite_results_overlapping_scopes"
    if compatibility is VersionScopeCompatibility.OVERLAP:
        return "unresolved_conditions", "overlapping_scopes_condition_relationship_unknown"
    return "unresolved_compatibility", "opposite_results_scope_compatibility_unknown"


def _positive(value, name):
    if type(value) is not int or value <= 0: raise ValueError("{} must be a positive integer.".format(name))
def _text(value, name):
    if not isinstance(value, str) or not value.strip(): raise ValueError("{} must be non-empty text.".format(name))
def _explain(status, reasons): return "{}: {}".format(status.value, ", ".join(sorted(set(reasons))))


__all__ = ["ClaimDisposition", "ClaimPairInteraction", "ProductCoverageSummary", "ProductEvaluationInput", "ProductEvaluationResult", "ProductEvaluationStatus", "ProductEvaluator", "ProductRelevance"]
