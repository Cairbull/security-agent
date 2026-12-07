"""Immutable input and output contracts for Assessment aggregation."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TypeVar, cast

from security_agent.assessment.claim_selection import ClaimSelectionResult
from security_agent.assessment.product_evaluation import (
    ProductEvaluationResult,
    ProductEvaluationStatus,
)
from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.selection_coverage import (
    ExtractorCoverageResult,
    ExtractorApplicability,
    SelectionCoverage,
    build_selection_coverage,
)
from security_agent.assessment.status import AssessmentStatus

_T = TypeVar("_T")


@dataclass(frozen=True)
class AssessmentAggregationInput:
    """Validated, snapshot-scoped inputs for pure Assessment aggregation."""

    vulnerability_id: int
    inventory_snapshot_id: int
    product_results: tuple[ProductEvaluationResult, ...]
    claim_selection_results: tuple[ClaimSelectionResult, ...]
    selection_coverage: SelectionCoverage

    def __post_init__(self) -> None:
        _positive(self.vulnerability_id, "vulnerability_id")
        _positive(self.inventory_snapshot_id, "inventory_snapshot_id")
        if not isinstance(self.selection_coverage, SelectionCoverage):
            raise TypeError("selection_coverage must be a SelectionCoverage.")
        if self.selection_coverage.vulnerability_id != self.vulnerability_id:
            raise ValueError("SelectionCoverage belongs to another Vulnerability.")

        product_results = _tuple_of(
            self.product_results, ProductEvaluationResult, "product_results"
        )
        selection_results = _tuple_of(
            self.claim_selection_results,
            ClaimSelectionResult,
            "claim_selection_results",
        )
        product_results = tuple(sorted(product_results, key=_product_sort_key))
        selection_results = tuple(
            sorted(selection_results, key=lambda item: (item.extractor_code, item.extractor_version))
        )
        object.__setattr__(self, "product_results", product_results)
        object.__setattr__(self, "claim_selection_results", selection_results)

        if any(result.vulnerability_id != self.vulnerability_id for result in product_results):
            raise ValueError("ProductEvaluationResult belongs to another Vulnerability.")
        if any(
            result.component.inventory_snapshot_id != self.inventory_snapshot_id
            for result in product_results
        ):
            raise ValueError("ProductEvaluationResult belongs to another InventorySnapshot.")
        if any(result.vulnerability_id != self.vulnerability_id for result in selection_results):
            raise ValueError("ClaimSelectionResult belongs to another Vulnerability.")

        component_keys = [_component_identity(result) for result in product_results]
        if len(component_keys) != len(set(component_keys)):
            raise ValueError("duplicate ProductEvaluationResult for an Inventory component.")

        policy_version = self.selection_coverage.assessment_policy_version
        if any(result.assessment_policy_version != policy_version for result in product_results):
            raise ValueError("ProductEvaluationResult policy version does not match SelectionCoverage.")

        _validate_selection_results(self.selection_coverage, selection_results)
        _validate_product_results(self.selection_coverage, product_results)


@dataclass(frozen=True)
class AssessmentEvaluationResult:
    """Immutable, auditable output of Assessment aggregation."""

    vulnerability_id: int
    inventory_snapshot_id: int
    status: AssessmentStatus
    product_results: tuple[ProductEvaluationResult, ...]
    claim_selection_results: tuple[ClaimSelectionResult, ...]
    selection_coverage: SelectionCoverage
    reason_codes: tuple[str, ...]
    summary: str
    explanation: str

    def __post_init__(self) -> None:
        if not isinstance(self.status, AssessmentStatus):
            raise TypeError("status must be an AssessmentStatus.")
        _require_text(self.summary, "summary")
        _require_text(self.explanation, "explanation")
        if isinstance(self.reason_codes, (str, bytes)):
            raise TypeError("reason_codes must be a collection of strings, not str or bytes.")
        reason_codes = _tuple_of(self.reason_codes, str, "reason_codes")
        if any(not reason.strip() for reason in reason_codes):
            raise ValueError("reason_codes must contain non-empty strings.")
        object.__setattr__(self, "reason_codes", tuple(sorted(set(reason_codes))))

        validated = AssessmentAggregationInput(
            vulnerability_id=self.vulnerability_id,
            inventory_snapshot_id=self.inventory_snapshot_id,
            product_results=self.product_results,
            claim_selection_results=self.claim_selection_results,
            selection_coverage=self.selection_coverage,
        )
        object.__setattr__(self, "product_results", validated.product_results)
        object.__setattr__(self, "claim_selection_results", validated.claim_selection_results)


class AssessmentAggregator:
    """Aggregate ready component evaluations without re-evaluating their inputs."""

    def aggregate(
        self,
        data: AssessmentAggregationInput,
    ) -> AssessmentEvaluationResult:
        if not isinstance(data, AssessmentAggregationInput):
            raise TypeError("data must be an AssessmentAggregationInput.")

        statuses = tuple(result.status for result in data.product_results)
        if ProductEvaluationStatus.AFFECTED in statuses:
            status = AssessmentStatus.AFFECTED
            reason_code = "component_affected"
            summary = "At least one component is affected."
            explanation = "At least one ProductEvaluationResult has status AFFECTED."
        elif ProductEvaluationStatus.NEEDS_REVIEW in statuses:
            status = AssessmentStatus.NEEDS_REVIEW
            reason_code = "component_needs_review"
            summary = "At least one component needs review."
            explanation = "At least one ProductEvaluationResult has status NEEDS_REVIEW."
        elif not data.selection_coverage.has_current_claims:
            status = AssessmentStatus.UNKNOWN
            reason_code = "no_current_claims"
            summary = "Current product evidence is unavailable."
            explanation = "Selection Coverage contains no current Claims."
        elif not data.product_results:
            status = AssessmentStatus.UNKNOWN
            reason_code = "no_product_results"
            summary = "No component evaluations are available."
            explanation = "No ProductEvaluationResult values were provided."
        elif not data.selection_coverage.coverage_complete:
            status = AssessmentStatus.UNKNOWN
            reason_code = "selection_coverage_incomplete"
            summary = "Source coverage is incomplete."
            explanation = "Selection Coverage is incomplete, so a complete negative conclusion cannot be made."
        elif ProductEvaluationStatus.UNKNOWN in statuses:
            status = AssessmentStatus.UNKNOWN
            reason_code = "component_unknown"
            summary = "At least one component has an unknown result."
            explanation = "At least one ProductEvaluationResult has status UNKNOWN."
        elif all(item is ProductEvaluationStatus.NOT_AFFECTED for item in statuses):
            status = AssessmentStatus.NOT_AFFECTED
            reason_code = "all_components_not_affected"
            summary = "All evaluated components are not affected."
            explanation = "Every ProductEvaluationResult is NOT_AFFECTED and Selection Coverage is complete."
        else:
            status = AssessmentStatus.UNKNOWN
            reason_code = "insufficient_aggregation_evidence"
            summary = "The overall result is unknown."
            explanation = "The component results do not establish another supported overall status."

        return AssessmentEvaluationResult(
            vulnerability_id=data.vulnerability_id,
            inventory_snapshot_id=data.inventory_snapshot_id,
            status=status,
            product_results=data.product_results,
            claim_selection_results=data.claim_selection_results,
            selection_coverage=data.selection_coverage,
            reason_codes=(reason_code,),
            summary=summary,
            explanation=explanation,
        )


def _validate_selection_results(
    coverage: SelectionCoverage,
    selection_results: tuple[ClaimSelectionResult, ...],
) -> None:
    expectations = tuple(entry.expectation for entry in coverage.entries)
    expected_pairs = {
        (expectation.extractor_code, expectation.extractor_version)
        for expectation in expectations
        if expectation.applicability is ExtractorApplicability.APPLICABLE
    }
    result_pairs = [(result.extractor_code, result.extractor_version) for result in selection_results]
    if len(result_pairs) != len(set(result_pairs)):
        raise ValueError("duplicate ClaimSelectionResult extractor pair.")
    if set(result_pairs) != expected_pairs:
        raise ValueError("ClaimSelectionResult pairs do not exactly match applicable expectations.")

    source_ids = {expectation.source_record_id for expectation in expectations}
    latest_by_source: dict[int, tuple[int, int]] = {}
    for expectation in expectations:
        latest = (expectation.latest_revision_id, expectation.latest_revision_number)
        previous = latest_by_source.setdefault(expectation.source_record_id, latest)
        if previous != latest:
            raise ValueError("Coverage expectations disagree on a SourceRecord's latest Revision.")

    for result in selection_results:
        records = result.source_records
        record_ids = [record.source_record_id for record in records]
        if len(record_ids) != len(set(record_ids)):
            raise ValueError("ClaimSelectionResult contains duplicate SourceRecord results.")
        if set(record_ids) != source_ids:
            raise ValueError("ClaimSelectionResult has missing or orphan SourceRecord results.")
        for record in records:
            if (record.latest_revision_id, record.latest_revision_number) != latest_by_source[
                record.source_record_id
            ]:
                raise ValueError("ClaimSelectionResult latest Revision does not match Coverage.")

    rebuilt = build_selection_coverage(
        vulnerability_id=coverage.vulnerability_id,
        assessment_policy_version=coverage.assessment_policy_version,
        expectations=expectations,
        selection_results=selection_results,
    )
    if rebuilt != coverage:
        raise ValueError("SelectionCoverage does not match ClaimSelectionResult provenance and selection.")


def _validate_product_results(
    coverage: SelectionCoverage,
    product_results: tuple[ProductEvaluationResult, ...],
) -> None:
    selected_by_id: dict[int, SelectedClaim] = {}
    entry_by_claim_id: dict[int, ExtractorCoverageResult] = {}
    for entry in coverage.entries:
        for selected in entry.selected_claims:
            if selected.claim_id in selected_by_id:
                raise ValueError("SelectionCoverage contains duplicate selected Claim IDs.")
            selected_by_id[selected.claim_id] = selected
            entry_by_claim_id[selected.claim_id] = entry

    expected_ids = set(selected_by_id)
    for result in product_results:
        if result.selection_coverage != coverage:
            raise ValueError("ProductEvaluationResult SelectionCoverage differs from the authoritative Coverage.")
        summary = result.coverage_summary
        expected_summary = (
            coverage.coverage_complete,
            coverage.has_current_claims,
            coverage.significant_applicability_gap,
            len(coverage.entries),
        )
        actual_summary = (
            summary.coverage_complete,
            summary.has_current_claims,
            summary.significant_applicability_gap,
            summary.entry_count,
        )
        if actual_summary != expected_summary:
            raise ValueError("ProductCoverageSummary does not match full SelectionCoverage.")

        disposition_ids = [item.claim_id for item in result.claim_dispositions]
        if len(disposition_ids) != len(set(disposition_ids)):
            raise ValueError("ProductEvaluationResult contains duplicate Claim IDs.")
        if set(disposition_ids) != expected_ids:
            raise ValueError("ProductEvaluationResult dispositions do not exactly cover selected Claims.")

        for disposition in result.claim_dispositions:
            selected = selected_by_id[disposition.claim_id]
            entry = entry_by_claim_id[disposition.claim_id]
            evaluation = disposition.evaluation
            actual_selected = evaluation.applicability.claim.selected_claim
            if actual_selected != selected or not _same_claim_provenance(actual_selected, selected):
                raise ValueError("Claim disposition does not reference the exact selected Claim provenance.")
            if evaluation.applicability.component != result.component:
                raise ValueError("Claim disposition belongs to another Inventory component or Snapshot.")
            if disposition.semantic_role is not entry.expectation.semantic_role:
                raise ValueError("Claim disposition semantic role differs from SelectionCoverage.")

            scope = disposition.version_scope
            expectation = entry.expectation
            scope_provenance = (
                scope.source_record_id,
                scope.source_record_revision_id,
                scope.extraction_id,
                scope.extractor_code,
                scope.extractor_version,
                scope.source_locator,
                scope.source_code,
                scope.policy_version,
            )
            expected_provenance = (
                expectation.source_record_id,
                expectation.latest_revision_id,
                entry.selected_extraction_id,
                expectation.extractor_code,
                expectation.extractor_version,
                selected.claim.source_locator,
                expectation.source_code,
                coverage.assessment_policy_version,
            )
            if scope_provenance != expected_provenance:
                raise ValueError("ClaimVersionScope provenance differs from its SelectionCoverage entry.")
            applicability = evaluation.applicability
            if (
                applicability.source_record_id != expectation.source_record_id
                or applicability.source_record_revision_id != expectation.latest_revision_id
                or applicability.extraction_id != entry.selected_extraction_id
                or applicability.source_locator != selected.claim.source_locator
            ):
                raise ValueError("Claim evaluation provenance differs from its SelectionCoverage entry.")


def _same_claim_provenance(actual: SelectedClaim, expected: SelectedClaim) -> bool:
    return (
        actual.claim_id,
        actual.vulnerability_id,
        actual.source_record_id,
        actual.source_record_revision_id,
        actual.extraction_id,
        actual.claim.source_locator,
    ) == (
        expected.claim_id,
        expected.vulnerability_id,
        expected.source_record_id,
        expected.source_record_revision_id,
        expected.extraction_id,
        expected.claim.source_locator,
    )


def _component_identity(result: ProductEvaluationResult) -> tuple[str, int | str]:
    component = result.component
    if component.is_virtual:
        return ("slot", component.component_type)
    if component.component_id is None:
        raise ValueError("persisted Inventory component requires component_id.")
    return ("component", component.component_id)


def _product_sort_key(result: ProductEvaluationResult) -> tuple[str, bool, int]:
    component = result.component
    return (component.component_type, component.is_virtual, component.component_id or 0)


def _tuple_of(
    values: Iterable[object], expected_type: type[_T], name: str
) -> tuple[_T, ...]:
    try:
        result = tuple(values)
    except TypeError as error:
        raise TypeError("{} must be an iterable.".format(name)) from error
    if any(not isinstance(item, expected_type) for item in result):
        raise TypeError("{} contains an invalid value type.".format(name))
    return cast(tuple[_T, ...], result)


def _positive(value: object, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise ValueError("{} must be a positive integer.".format(name))


def _require_text(value: object, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be non-empty text.".format(name))


__all__ = [
    "AssessmentAggregationInput",
    "AssessmentAggregator",
    "AssessmentEvaluationResult",
]
