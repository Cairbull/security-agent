"""Build one Ubuntu-scope Assessment draft from evaluation results.

The builder owns the approved negative-verdict guard (D-A): when the aggregate
status is ``not_affected`` and product-scoped selection excluded one or more
Ubuntu Claims for the vulnerability, the draft persists ``unknown`` with the
explicit reason ``product_scope_excluded_claims`` instead. ``affected`` and
``needs_review`` verdicts are never downgraded by the guard. The original
aggregation result is embedded in the frozen decision trace (compact form) so
diagnostics survive persistence, and the runner keeps the full in-memory
result for the caller.
"""

from dataclasses import dataclass
from datetime import datetime

from security_agent.assessment.assessment_aggregator import AssessmentEvaluationResult
from security_agent.assessment.claim_evaluation import (
    ClaimOutcome,
    InventoryComponentRef,
    InventoryPresence,
)
from security_agent.assessment.dto import (
    AffectedProductClaimInputDraft,
    AffectedProductExtractionInputDraft,
    AssessmentData,
    AssessmentDraft,
    AssessmentEvidenceDraft,
    InventoryComponentInputDraft,
    InventoryComponentSlotInputDraft,
    SourceRecordRevisionInputDraft,
    VulnerabilitySourceRecordInputDraft,
)
from security_agent.assessment.status import AssessmentStatus

PRODUCT_SCOPE_NEGATIVE_REASON_CODE = "product_scope_excluded_claims"
PRODUCT_SCOPE_NEGATIVE_SUMMARY = (
    "Product-scoped selection excluded affected-package claims; a negative "
    "verdict is not established."
)

_EVIDENCE_POLARITY_BY_OUTCOME = {
    ClaimOutcome.AFFECTED: "supports_affected",
    ClaimOutcome.NOT_AFFECTED: "supports_not_affected",
    ClaimOutcome.NOT_APPLICABLE: "neutral",
    ClaimOutcome.UNKNOWN: "insufficient",
    ClaimOutcome.NEEDS_REVIEW: "insufficient",
}

_EVIDENCE_POLARITY_BY_PRESENCE = {
    InventoryPresence.PRESENT: "neutral",
    InventoryPresence.ABSENT: "supports_not_affected",
    InventoryPresence.UNKNOWN: "insufficient",
    InventoryPresence.MISSING: "insufficient",
}


def _require_positive_id(value: object, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise ValueError("{} must be a positive integer.".format(name))


def _require_text(value: object, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be non-empty text.".format(name))


@dataclass(frozen=True)
class UbuntuAssessmentRecordFacts:
    """Per-correlated-record facts the draft needs for inputs and exclusion counts."""

    source_record_id: int
    source_code: str
    source_record_revision_id: int
    vulnerability_source_record_id: int
    selected_extraction_id: int | None
    # Extraction claims_count; None when the record has no selected extraction.
    stored_claims: int | None
    selected_claim_ids: tuple[int, ...]

    def __post_init__(self) -> None:
        _require_positive_id(self.source_record_id, "source_record_id")
        _require_text(self.source_code, "source_code")
        _require_positive_id(self.source_record_revision_id, "source_record_revision_id")
        _require_positive_id(
            self.vulnerability_source_record_id, "vulnerability_source_record_id"
        )
        if self.selected_extraction_id is not None:
            _require_positive_id(self.selected_extraction_id, "selected_extraction_id")
        if self.stored_claims is not None:
            if type(self.stored_claims) is not int or self.stored_claims < 0:
                raise ValueError("stored_claims must be a non-negative integer or None.")
        claim_ids = tuple(self.selected_claim_ids)
        if any(type(claim_id) is not int or claim_id <= 0 for claim_id in claim_ids):
            raise ValueError("selected_claim_ids must contain positive integers.")
        if len(set(claim_ids)) != len(claim_ids):
            raise ValueError("selected_claim_ids must be unique.")
        object.__setattr__(self, "selected_claim_ids", claim_ids)

    def excluded_claims(self, ubuntu_source_code: str) -> int:
        """Conservative exclusion count for one Ubuntu record (D-A/D4).

        Only Ubuntu-source records with a known extraction count contribute;
        the count never goes below zero and never counts other sources'
        ecosystem exclusions.
        """
        if self.source_code != ubuntu_source_code or self.stored_claims is None:
            return 0
        return max(0, self.stored_claims - len(self.selected_claim_ids))


@dataclass(frozen=True)
class UbuntuAssessmentScope:
    """The declared selection scope for one assessed vulnerability."""

    ecosystem: str
    product_names: frozenset[str]
    ubuntu_source_code: str
    selection_alias_rule_ids: tuple[str, ...] = ()
    selection_alias_ruleset_version: str | None = None

    def __post_init__(self) -> None:
        _require_text(self.ecosystem, "ecosystem")
        _require_text(self.ubuntu_source_code, "ubuntu_source_code")
        if not isinstance(self.product_names, frozenset) or not self.product_names:
            raise ValueError("product_names must be a non-empty frozenset.")
        for name in self.product_names:
            _require_text(name, "product_names member")
        if not isinstance(self.selection_alias_rule_ids, tuple):
            raise ValueError("selection_alias_rule_ids must be a tuple.")
        for rule_id in self.selection_alias_rule_ids:
            _require_text(rule_id, "selection_alias_rule_ids member")
        if len(set(self.selection_alias_rule_ids)) != len(
            self.selection_alias_rule_ids
        ):
            raise ValueError("selection_alias_rule_ids must be unique.")
        if self.selection_alias_ruleset_version is not None:
            _require_text(
                self.selection_alias_ruleset_version,
                "selection_alias_ruleset_version",
            )
        if bool(self.selection_alias_rule_ids) != (
            self.selection_alias_ruleset_version is not None
        ):
            raise ValueError(
                "selection_alias_rule_ids and selection_alias_ruleset_version "
                "must be provided together."
            )


@dataclass(frozen=True)
class UbuntuAssessmentDraftResult:
    draft: AssessmentDraft
    guard_applied: bool
    excluded_claims: int
    final_status: AssessmentStatus


def build_ubuntu_assessment_draft(
    *,
    aggregation: AssessmentEvaluationResult,
    component_ref: InventoryComponentRef,
    component_presence: InventoryPresence,
    record_facts: tuple[UbuntuAssessmentRecordFacts, ...],
    scope: UbuntuAssessmentScope,
    policy_version: str,
    engine_version: str,
    evaluated_at: datetime,
    supersedes_assessment_id: int | None,
) -> UbuntuAssessmentDraftResult:
    if not isinstance(aggregation, AssessmentEvaluationResult):
        raise TypeError("aggregation must be an AssessmentEvaluationResult.")
    if not isinstance(component_ref, InventoryComponentRef):
        raise TypeError("component_ref must be an InventoryComponentRef.")
    if not isinstance(component_presence, InventoryPresence):
        raise TypeError("component_presence must be an InventoryPresence.")
    facts = tuple(record_facts)
    if any(not isinstance(item, UbuntuAssessmentRecordFacts) for item in facts):
        raise TypeError("record_facts must contain UbuntuAssessmentRecordFacts values.")
    if not isinstance(scope, UbuntuAssessmentScope):
        raise TypeError("scope must be an UbuntuAssessmentScope.")
    _require_text(policy_version, "policy_version")
    _require_text(engine_version, "engine_version")
    if not isinstance(evaluated_at, datetime) or evaluated_at.tzinfo is None:
        raise ValueError("evaluated_at must be a timezone-aware datetime.")
    if supersedes_assessment_id is not None:
        _require_positive_id(supersedes_assessment_id, "supersedes_assessment_id")

    excluded_claims = sum(
        item.excluded_claims(scope.ubuntu_source_code) for item in facts
    )

    # Integrity: every evaluated Claim disposition must have input provenance
    # among the supplied record facts; otherwise the draft would reference an
    # unknown input key.
    selected_claim_ids = {
        claim_id for item in facts for claim_id in item.selected_claim_ids
    }
    evaluated_claim_ids = {
        disposition.claim_id
        for product_result in aggregation.product_results
        for disposition in product_result.claim_dispositions
    }
    missing = sorted(evaluated_claim_ids - selected_claim_ids)
    if missing:
        raise ValueError(
            "Evaluated Claims have no record-fact provenance (claims={}).".format(missing)
        )

    guard_applied = (
        aggregation.status is AssessmentStatus.NOT_AFFECTED and excluded_claims > 0
    )
    if guard_applied:
        final_status = AssessmentStatus.UNKNOWN
        reason_code = PRODUCT_SCOPE_NEGATIVE_REASON_CODE
        summary = PRODUCT_SCOPE_NEGATIVE_SUMMARY
    else:
        final_status = aggregation.status
        if not aggregation.reason_codes:
            raise ValueError("Aggregation result has no reason codes.")
        reason_code = aggregation.reason_codes[0]
        summary = aggregation.summary

    inputs: list = []
    evidence: list = []

    if component_ref.component_id is not None:
        component_key = "component:{}".format(component_ref.component_id)
        inputs.append(
            InventoryComponentInputDraft(
                component_key,
                "Evaluated Inventory component.",
                component_ref.component_id,
            )
        )
    else:
        component_key = "component-slot:{}".format(component_ref.component_type)
        inputs.append(
            InventoryComponentSlotInputDraft(
                component_key,
                "Evaluated Inventory component slot (not present in the snapshot).",
                component_ref.component_type,
                {"presence": component_presence.value},
            )
        )
    evidence.append(
        AssessmentEvidenceDraft(
            component_key,
            "inventory_state",
            _EVIDENCE_POLARITY_BY_PRESENCE[component_presence],
            "Inventory component presence: {}.".format(component_presence.value),
        )
    )

    for item in facts:
        record_id = item.source_record_id
        revision_key = "revision:{}".format(record_id)
        inputs.append(
            SourceRecordRevisionInputDraft(
                revision_key,
                "Correlated source revision for this assessment.",
                item.source_record_revision_id,
                item.vulnerability_source_record_id,
            )
        )
        inputs.append(
            VulnerabilitySourceRecordInputDraft(
                "correlation:{}".format(record_id),
                "Exact Vulnerability-to-SourceRecord correlation.",
                item.source_record_revision_id,
                item.vulnerability_source_record_id,
            )
        )
        if item.selected_extraction_id is not None:
            inputs.append(
                AffectedProductExtractionInputDraft(
                    "extraction:{}".format(record_id),
                    "Completed extractor result backing this assessment.",
                    item.source_record_revision_id,
                    item.selected_extraction_id,
                    item.vulnerability_source_record_id,
                )
            )
        for claim_id in item.selected_claim_ids:
            inputs.append(
                AffectedProductClaimInputDraft(
                    "claim:{}".format(claim_id),
                    "Selected affected-product Claim evaluated in this assessment.",
                    claim_id,
                    item.source_record_revision_id,
                    item.selected_extraction_id,
                    item.vulnerability_source_record_id,
                )
            )

    for product_result in aggregation.product_results:
        for disposition in product_result.claim_dispositions:
            evidence.append(
                AssessmentEvidenceDraft(
                    "claim:{}".format(disposition.claim_id),
                    "affected_product_claim",
                    _EVIDENCE_POLARITY_BY_OUTCOME[disposition.claim_outcome],
                    "{} ({})".format(
                        disposition.explanation, disposition.reason_code
                    ),
                )
            )

    trace = {
        "policy_version": policy_version,
        "scope": {
            "ecosystem": scope.ecosystem,
            "product_names": sorted(scope.product_names),
            "selection_alias_ruleset_version": scope.selection_alias_ruleset_version,
            "selection_alias_rule_ids": list(scope.selection_alias_rule_ids),
            "records": [
                {
                    "source_record_id": item.source_record_id,
                    "source_code": item.source_code,
                    "source_record_revision_id": item.source_record_revision_id,
                    "stored_claims": item.stored_claims,
                    "selected_claims": len(item.selected_claim_ids),
                    "excluded_claims": item.excluded_claims(scope.ubuntu_source_code),
                }
                for item in facts
            ],
        },
        "aggregation": {
            "status": aggregation.status.value,
            "reason_codes": list(aggregation.reason_codes),
            "summary": aggregation.summary,
            "explanation": aggregation.explanation,
            "components": [
                {
                    "component_type": product_result.component.component_type,
                    "component_id": product_result.component.component_id,
                    "status": product_result.status.value,
                    "reason_codes": list(product_result.reason_codes),
                }
                for product_result in aggregation.product_results
            ],
            "claims": [
                {
                    "claim_id": disposition.claim_id,
                    "semantic_role": disposition.semantic_role.value,
                    "relevance": disposition.relevance.value,
                    "outcome": disposition.claim_outcome.value,
                    "decision_basis": disposition.decision_basis.value,
                    "reason_code": disposition.reason_code,
                }
                for product_result in aggregation.product_results
                for disposition in product_result.claim_dispositions
            ],
        },
        "guard": {
            "applied": guard_applied,
            "reason_code": reason_code if guard_applied else None,
            "excluded_claims": excluded_claims,
            "original_status": aggregation.status.value,
            "final_status": final_status.value,
        },
    }

    assessment = AssessmentData(
        vulnerability_id=aggregation.vulnerability_id,
        inventory_snapshot_id=aggregation.inventory_snapshot_id,
        status=final_status.value,
        policy_version=policy_version,
        engine_version=engine_version,
        engine_build_ref=None,
        decision_trace=trace,
        reason_code=reason_code,
        summary=summary,
        supersedes_assessment_id=supersedes_assessment_id,
        evaluated_at=evaluated_at,
    )
    draft = AssessmentDraft(assessment, tuple(inputs), tuple(evidence))
    return UbuntuAssessmentDraftResult(
        draft=draft,
        guard_applied=guard_applied,
        excluded_claims=excluded_claims,
        final_status=final_status,
    )


__all__ = [
    "PRODUCT_SCOPE_NEGATIVE_REASON_CODE",
    "PRODUCT_SCOPE_NEGATIVE_SUMMARY",
    "UbuntuAssessmentDraftResult",
    "UbuntuAssessmentRecordFacts",
    "UbuntuAssessmentScope",
    "build_ubuntu_assessment_draft",
]