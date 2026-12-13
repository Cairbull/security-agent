"""Prepare provenance-bound Claim context for each Inventory component."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from security_agent.assessment.assessment_policy import AssessmentPolicy
from security_agent.assessment.claim_evaluation import (
    ClaimApplicabilityEvaluator,
    ClaimApplicabilityInput,
    ClaimApplicabilityResult,
    ClaimData,
    InventoryComponentData,
    InventoryComponentRef,
    InventoryVersionSource,
)
from security_agent.assessment.claim_source_context import ClaimSourceContext
from security_agent.assessment.claim_version_scope import (
    ClaimVersionScope,
    ClaimVersionScopeBuilder,
    ClaimVersionScopeInput,
    VersionInterpretationPolicy,
)
from security_agent.assessment.exceptions import (
    AssessmentInputValidationError,
    AssessmentIntegrityError,
)
from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.selection_coverage import (
    ExtractorApplicability,
    SelectionCoverage,
    SelectionCoverageStatus,
)


VersionSourceKey = tuple[int, InventoryComponentRef]


@dataclass(frozen=True)
class PreparedClaimComponentContext:
    """Evaluator inputs and results for one exact Claim/component pair."""

    selected_claim: SelectedClaim
    component: InventoryComponentData
    applicability: ClaimApplicabilityResult
    source_context: ClaimSourceContext
    version_scope: ClaimVersionScope

    def __post_init__(self) -> None:
        if not isinstance(self.selected_claim, SelectedClaim):
            raise TypeError("selected_claim must be a SelectedClaim.")
        if not isinstance(self.component, InventoryComponentData):
            raise TypeError("component must be an InventoryComponentData.")
        if not isinstance(self.applicability, ClaimApplicabilityResult):
            raise TypeError("applicability must be a ClaimApplicabilityResult.")
        if not isinstance(self.source_context, ClaimSourceContext):
            raise TypeError("source_context must be a ClaimSourceContext.")
        if not isinstance(self.version_scope, ClaimVersionScope):
            raise TypeError("version_scope must be a ClaimVersionScope.")

        if (
            self.applicability.claim.selected_claim != self.selected_claim
            or self.applicability.component != self.component.ref
            or self.source_context.selected_claim != self.selected_claim
        ):
            raise ValueError(
                "prepared Claim context must retain the exact Claim and Inventory component."
            )
        context = self.source_context
        scope = self.version_scope
        expected_scope_provenance = (
            self.selected_claim.claim_id,
            context.source_code,
            self.selected_claim.source_record_id,
            self.selected_claim.source_record_revision_id,
            self.selected_claim.extraction_id,
            context.extractor_code,
            context.extractor_version,
            self.selected_claim.claim.source_locator,
        )
        actual_scope_provenance = (
            scope.claim_id,
            scope.source_code,
            scope.source_record_id,
            scope.source_record_revision_id,
            scope.extraction_id,
            scope.extractor_code,
            scope.extractor_version,
            scope.source_locator,
        )
        if expected_scope_provenance != actual_scope_provenance:
            raise ValueError(
                "ClaimVersionScope provenance must match the selected Claim and Source Context."
            )


class ClaimContextPreparer:
    """Build current Claim contexts without inferring source or version rules."""

    def __init__(
        self,
        *,
        applicability_evaluator: ClaimApplicabilityEvaluator,
        assessment_policy: AssessmentPolicy,
        version_interpretation_policy: VersionInterpretationPolicy,
    ) -> None:
        if not isinstance(applicability_evaluator, ClaimApplicabilityEvaluator):
            raise TypeError(
                "applicability_evaluator must be a ClaimApplicabilityEvaluator."
            )
        if not isinstance(assessment_policy, AssessmentPolicy):
            raise TypeError("assessment_policy must be an AssessmentPolicy.")
        if not isinstance(
            version_interpretation_policy, VersionInterpretationPolicy
        ):
            raise TypeError(
                "version_interpretation_policy must be a VersionInterpretationPolicy."
            )
        if assessment_policy.policy_version != version_interpretation_policy.policy_version:
            raise AssessmentInputValidationError(
                "AssessmentPolicy and VersionInterpretationPolicy versions must match."
            )

        self._applicability_evaluator = applicability_evaluator
        self._assessment_policy = assessment_policy
        self._version_interpretation_policy = version_interpretation_policy
        self._version_scope_builder = ClaimVersionScopeBuilder(
            version_interpretation_policy
        )

    def prepare(
        self,
        *,
        selection_coverage: SelectionCoverage,
        components: Sequence[InventoryComponentData],
        version_sources: Mapping[VersionSourceKey, InventoryVersionSource | None],
    ) -> tuple[PreparedClaimComponentContext, ...]:
        if not isinstance(selection_coverage, SelectionCoverage):
            raise TypeError("selection_coverage must be a SelectionCoverage.")
        if not isinstance(components, Sequence):
            raise TypeError("components must be a sequence of InventoryComponentData.")
        if not isinstance(version_sources, Mapping):
            raise TypeError("version_sources must be a mapping.")
        if (
            selection_coverage.assessment_policy_version
            != self._assessment_policy.policy_version
        ):
            raise AssessmentIntegrityError(
                "SelectionCoverage policy version does not match AssessmentPolicy."
            )

        component_values = tuple(components)
        if any(
            not isinstance(component, InventoryComponentData)
            for component in component_values
        ):
            raise TypeError("components must contain InventoryComponentData values.")
        component_refs = tuple(component.ref for component in component_values)
        if len(component_refs) != len(set(component_refs)):
            raise AssessmentInputValidationError(
                "components must not contain duplicate InventoryComponentRef values."
            )
        snapshot_ids = {
            component.ref.inventory_snapshot_id for component in component_values
        }
        if len(snapshot_ids) > 1:
            raise AssessmentInputValidationError(
                "all components must belong to the same Inventory Snapshot."
            )

        claims = selection_coverage.selected_claims
        claim_ids = [claim.claim_id for claim in claims]
        if len(claim_ids) != len(set(claim_ids)):
            raise AssessmentIntegrityError(
                "SelectionCoverage contains duplicate selected Claim IDs."
            )

        source_contexts: dict[int, ClaimSourceContext] = {}
        version_scopes: dict[int, ClaimVersionScope] = {}
        for claim in claims:
            matching_entries = [
                entry
                for entry in selection_coverage.entries
                if any(
                    selected.claim_id == claim.claim_id
                    for selected in entry.selected_claims
                )
            ]
            if len(matching_entries) != 1:
                raise AssessmentIntegrityError(
                    "Each selected Claim must belong to exactly one SelectionCoverage entry."
                )
            entry = matching_entries[0]
            matching_claims = [
                selected
                for selected in entry.selected_claims
                if selected.claim_id == claim.claim_id
            ]
            if len(matching_claims) != 1 or matching_claims[0] != claim:
                raise AssessmentIntegrityError(
                    "SelectionCoverage does not contain the exact selected Claim value."
                )
            expectation = entry.expectation
            if (
                not entry.selection_complete
                or entry.selection_status is not SelectionCoverageStatus.SELECTED
                or expectation.applicability is not ExtractorApplicability.APPLICABLE
                or expectation.extractor_code is None
                or expectation.extractor_version is None
                or entry.selected_extraction_id != claim.extraction_id
                or expectation.source_record_id != claim.source_record_id
                or expectation.latest_revision_id != claim.source_record_revision_id
            ):
                raise AssessmentIntegrityError(
                    "Selected Claim provenance is not a completed current "
                    "SelectionCoverage result."
                )

            rule = self._assessment_policy.rule_for(
                expectation.source_code,
                expectation.extractor_code,
                expectation.extractor_version,
            )
            if (
                rule is None
                or rule.applicability is not expectation.applicability
                or rule.semantic_role is not expectation.semantic_role
            ):
                raise AssessmentIntegrityError(
                    "SelectionCoverage expectation does not match its exact "
                    "AssessmentPolicy rule."
                )

            source_context = ClaimSourceContext.from_coverage(claim, entry)
            source_contexts[claim.claim_id] = source_context
            version_scopes[claim.claim_id] = self._version_scope_builder.build(
                ClaimVersionScopeInput(
                    selected_claim=claim,
                    source_context=source_context,
                    policy_version=self._version_interpretation_policy.policy_version,
                )
            )

        version_source_values = dict(version_sources)
        for key, version_source in version_source_values.items():
            if (
                not isinstance(key, tuple)
                or len(key) != 2
                or type(key[0]) is not int
                or not isinstance(key[1], InventoryComponentRef)
            ):
                raise TypeError(
                    "version_sources keys must be (claim_id, InventoryComponentRef) pairs."
                )
            if version_source is not None and not isinstance(
                version_source, InventoryVersionSource
            ):
                raise TypeError(
                    "version_sources values must be InventoryVersionSource values or None."
                )

        expected_keys = {
            (claim.claim_id, component.ref)
            for claim in claims
            for component in component_values
        }
        actual_keys = set(version_source_values)
        if actual_keys != expected_keys:
            missing = expected_keys - actual_keys
            extra = actual_keys - expected_keys
            raise AssessmentInputValidationError(
                "version_sources must exactly cover Claim/component pairs "
                "(missing={}, extra={}).".format(len(missing), len(extra))
            )

        prepared: list[PreparedClaimComponentContext] = []
        for claim in claims:
            source_context = source_contexts[claim.claim_id]
            version_scope = version_scopes[claim.claim_id]
            for component in component_values:
                applicability = self._applicability_evaluator.evaluate(
                    ClaimApplicabilityInput(
                        claim=ClaimData(claim),
                        component=component,
                        version_scope=version_scope,
                        version_source=version_source_values[
                            (claim.claim_id, component.ref)
                        ],
                    )
                )
                prepared.append(
                    PreparedClaimComponentContext(
                        selected_claim=claim,
                        component=component,
                        applicability=applicability,
                        source_context=source_context,
                        version_scope=version_scope,
                    )
                )
        return tuple(prepared)


__all__ = [
    "ClaimContextPreparer",
    "PreparedClaimComponentContext",
    "VersionSourceKey",
]
