"""Prepare exact per-component inputs for Product Evaluator from upstream results."""

from __future__ import annotations

from collections.abc import Sequence

from security_agent.assessment.claim_context_preparation import (
    PreparedClaimComponentContext,
)
from security_agent.assessment.claim_evaluation import (
    ClaimEvaluationResult,
    InventoryComponentRef,
)
from security_agent.assessment.exceptions import (
    AssessmentInputValidationError,
    AssessmentIntegrityError,
)
from security_agent.assessment.product_evaluation import ProductEvaluationInput
from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.selection_coverage import SelectionCoverage


class ProductEvaluationPreparer:
    """Group evaluated Claims into one validated input per Inventory component.

    The preparer is pure and stateless. It consumes already prepared
    Claim/component contexts and already evaluated Claim results; it never runs
    ClaimEvaluator or infers missing evaluation facts.
    """

    def prepare(
        self,
        *,
        selection_coverage: SelectionCoverage,
        assessment_policy_version: str,
        prepared_contexts: Sequence[PreparedClaimComponentContext],
        claim_results: Sequence[ClaimEvaluationResult],
    ) -> tuple[ProductEvaluationInput, ...]:
        _validate_arguments(
            selection_coverage,
            assessment_policy_version,
            prepared_contexts,
            claim_results,
        )

        context_values = tuple(prepared_contexts)
        result_values = tuple(claim_results)
        if any(
            not isinstance(context, PreparedClaimComponentContext)
            for context in context_values
        ):
            raise TypeError(
                "prepared_contexts must contain PreparedClaimComponentContext values."
            )
        if any(
            not isinstance(result, ClaimEvaluationResult) for result in result_values
        ):
            raise TypeError(
                "claim_results must contain ClaimEvaluationResult values."
            )

        if selection_coverage.assessment_policy_version != assessment_policy_version:
            raise AssessmentIntegrityError(
                "SelectionCoverage policy version does not match "
                "assessment_policy_version."
            )

        selected_claims = selection_coverage.selected_claims
        selected_claim_ids = [claim.claim_id for claim in selected_claims]
        if len(selected_claim_ids) != len(set(selected_claim_ids)):
            raise AssessmentIntegrityError(
                "SelectionCoverage contains duplicate selected Claim IDs."
            )
        if not selected_claims:
            if context_values or result_values:
                raise AssessmentIntegrityError(
                    "Prepared contexts and Claim results must be empty when "
                    "SelectionCoverage has no current selected Claims."
                )
            return ()

        contexts_by_key = _contexts_by_key(context_values)
        results_by_key = _results_by_key(result_values)
        snapshot_id = _validate_snapshots(contexts_by_key, results_by_key)
        selected_by_id = {claim.claim_id: claim for claim in selected_claims}

        _validate_claim_coverage(
            selected_claim_ids,
            contexts_by_key,
            results_by_key,
        )
        _validate_pairs(contexts_by_key, results_by_key, selected_by_id)

        component_refs = {ref for _, ref in contexts_by_key}
        return tuple(
            _build_input(
                ref=ref,
                vulnerability_id=selection_coverage.vulnerability_id,
                inventory_snapshot_id=snapshot_id,
                contexts_by_key=contexts_by_key,
                results_by_key=results_by_key,
                selection_coverage=selection_coverage,
                assessment_policy_version=assessment_policy_version,
            )
            for ref in sorted(component_refs, key=_component_sort_key)
        )


def _validate_arguments(
    selection_coverage: object,
    assessment_policy_version: object,
    prepared_contexts: object,
    claim_results: object,
) -> None:
    if not isinstance(selection_coverage, SelectionCoverage):
        raise TypeError("selection_coverage must be a SelectionCoverage.")
    if (
        not isinstance(assessment_policy_version, str)
        or not assessment_policy_version.strip()
    ):
        raise AssessmentInputValidationError(
            "assessment_policy_version must be non-empty text."
        )
    if not isinstance(prepared_contexts, Sequence):
        raise TypeError(
            "prepared_contexts must be a sequence of "
            "PreparedClaimComponentContext values."
        )
    if not isinstance(claim_results, Sequence):
        raise TypeError(
            "claim_results must be a sequence of ClaimEvaluationResult values."
        )


def _contexts_by_key(
    contexts: tuple[PreparedClaimComponentContext, ...],
) -> dict[tuple[int, InventoryComponentRef], PreparedClaimComponentContext]:
    keyed: dict[
        tuple[int, InventoryComponentRef], PreparedClaimComponentContext
    ] = {}
    for context in contexts:
        key = (context.selected_claim.claim_id, context.component.ref)
        if key in keyed:
            raise AssessmentInputValidationError(
                "prepared contexts must contain unique Claim/component pairs."
            )
        keyed[key] = context
    return keyed


def _results_by_key(
    results: tuple[ClaimEvaluationResult, ...],
) -> dict[tuple[int, InventoryComponentRef], ClaimEvaluationResult]:
    keyed: dict[tuple[int, InventoryComponentRef], ClaimEvaluationResult] = {}
    for result in results:
        key = (result.claim_id, result.applicability.component)
        if key in keyed:
            raise AssessmentInputValidationError(
                "Claim results must contain unique Claim/component pairs."
            )
        keyed[key] = result
    return keyed


def _validate_snapshots(
    contexts_by_key: dict[
        tuple[int, InventoryComponentRef], PreparedClaimComponentContext
    ],
    results_by_key: dict[tuple[int, InventoryComponentRef], ClaimEvaluationResult],
) -> int:
    if not contexts_by_key:
        raise AssessmentInputValidationError(
            "prepared contexts are missing current selected Claims."
        )
    context_snapshots = {ref.inventory_snapshot_id for _, ref in contexts_by_key}
    if len(context_snapshots) != 1:
        raise AssessmentInputValidationError(
            "all prepared contexts must belong to the same Inventory Snapshot."
        )
    snapshot_id = next(iter(context_snapshots))

    result_snapshots = {ref.inventory_snapshot_id for _, ref in results_by_key}
    if len(result_snapshots) > 1:
        raise AssessmentInputValidationError(
            "all Claim results must belong to the same Inventory Snapshot."
        )
    if result_snapshots and result_snapshots != context_snapshots:
        raise AssessmentIntegrityError(
            "Claim result belongs to another Inventory Snapshot than the "
            "prepared contexts."
        )
    return snapshot_id


def _validate_claim_coverage(
    selected_claim_ids: list[int],
    contexts_by_key: dict[
        tuple[int, InventoryComponentRef], PreparedClaimComponentContext
    ],
    results_by_key: dict[tuple[int, InventoryComponentRef], ClaimEvaluationResult],
) -> None:
    selected_ids = set(selected_claim_ids)
    context_claim_ids = {claim_id for claim_id, _ in contexts_by_key}
    result_claim_ids = {claim_id for claim_id, _ in results_by_key}

    unknown_context_ids = sorted(context_claim_ids - selected_ids)
    if unknown_context_ids:
        raise AssessmentIntegrityError(
            "prepared contexts contain Claims that are not current selected "
            "Claims (claims={}).".format(unknown_context_ids)
        )

    missing_context_ids = sorted(result_claim_ids - context_claim_ids)
    if missing_context_ids:
        raise AssessmentInputValidationError(
            "Claim results have no prepared context (claims={}).".format(
                missing_context_ids
            )
        )

    extra_context_ids = sorted(context_claim_ids - result_claim_ids)
    if extra_context_ids:
        raise AssessmentInputValidationError(
            "prepared contexts have no Claim evaluation result (claims={}).".format(
                extra_context_ids
            )
        )

    missing_selected_ids = sorted(selected_ids - context_claim_ids)
    if missing_selected_ids:
        raise AssessmentInputValidationError(
            "prepared contexts are missing current selected Claims "
            "(claims={}).".format(missing_selected_ids)
        )

    component_refs = {ref for _, ref in contexts_by_key}
    for claim_id in selected_claim_ids:
        claim_context_refs = {
            ref for candidate_id, ref in contexts_by_key if candidate_id == claim_id
        }
        if claim_context_refs != component_refs:
            missing_refs = sorted(
                _ref_sort_text(ref) for ref in component_refs - claim_context_refs
            )
            raise AssessmentInputValidationError(
                "every current selected Claim requires exactly one prepared "
                "context per Inventory component "
                "(claim_id={}, missing={}).".format(claim_id, missing_refs)
            )
        claim_result_refs = {
            ref for candidate_id, ref in results_by_key if candidate_id == claim_id
        }
        if claim_result_refs != component_refs:
            missing_refs = sorted(
                _ref_sort_text(ref) for ref in component_refs - claim_result_refs
            )
            extra_refs = sorted(
                _ref_sort_text(ref) for ref in claim_result_refs - component_refs
            )
            raise AssessmentInputValidationError(
                "every current selected Claim requires exactly one Claim result "
                "per Inventory component (claim_id={}, missing={}, extra={}).".format(
                    claim_id, missing_refs, extra_refs
                )
            )


def _validate_pairs(
    contexts_by_key: dict[
        tuple[int, InventoryComponentRef], PreparedClaimComponentContext
    ],
    results_by_key: dict[tuple[int, InventoryComponentRef], ClaimEvaluationResult],
    selected_by_id: dict[int, SelectedClaim],
) -> None:
    for key, result in results_by_key.items():
        context = contexts_by_key[key]
        if context.selected_claim != selected_by_id[result.claim_id]:
            raise AssessmentIntegrityError(
                "prepared context does not retain the exact selected Claim for "
                "its claim_id."
            )
        if result.applicability.claim.selected_claim != context.selected_claim:
            raise AssessmentIntegrityError(
                "Claim evaluation result provenance does not match its prepared "
                "context."
            )
        if result.applicability != context.applicability:
            raise AssessmentIntegrityError(
                "Claim evaluation applicability does not match its prepared "
                "context."
            )


def _build_input(
    *,
    ref: InventoryComponentRef,
    vulnerability_id: int,
    inventory_snapshot_id: int,
    contexts_by_key: dict[
        tuple[int, InventoryComponentRef], PreparedClaimComponentContext
    ],
    results_by_key: dict[tuple[int, InventoryComponentRef], ClaimEvaluationResult],
    selection_coverage: SelectionCoverage,
    assessment_policy_version: str,
) -> ProductEvaluationInput:
    contexts = sorted(
        (
            context
            for (_, component_ref), context in contexts_by_key.items()
            if component_ref == ref
        ),
        key=lambda context: context.selected_claim.claim_id,
    )
    results = sorted(
        (
            result
            for (_, component_ref), result in results_by_key.items()
            if component_ref == ref
        ),
        key=lambda result: result.claim_id,
    )
    return ProductEvaluationInput(
        vulnerability_id=vulnerability_id,
        inventory_snapshot_id=inventory_snapshot_id,
        component=ref,
        claim_results=tuple(results),
        source_contexts=tuple(context.source_context for context in contexts),
        version_scopes=tuple(context.version_scope for context in contexts),
        selection_coverage=selection_coverage,
        assessment_policy_version=assessment_policy_version,
    )


def _component_sort_key(
    ref: InventoryComponentRef,
) -> tuple[str, bool, int, int]:
    return (
        ref.component_type,
        ref.is_virtual,
        ref.inventory_snapshot_id,
        ref.component_id or 0,
    )


def _ref_sort_text(ref: InventoryComponentRef) -> str:
    return "{}/virtual={}/snapshot={}/component={}".format(
        ref.component_type,
        ref.is_virtual,
        ref.inventory_snapshot_id,
        ref.component_id,
    )


__all__ = ["ProductEvaluationPreparer"]
