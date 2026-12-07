"""Business-logic tests for deterministic Assessment aggregation."""

from dataclasses import replace

import pytest

from security_agent.assessment import assessment_aggregator
from security_agent.assessment.product_evaluation import ProductEvaluationStatus
from security_agent.assessment.status import AssessmentStatus
from test_assessment_aggregator import (
    EXTRACTOR_A,
    VULNERABILITY_ID,
    _coverage_and_selections,
    _product_result,
    _selected_claim,
    _simple_coverage,
    _source_record,
    _valid_input,
)
from security_agent.assessment.selection import SelectionStatus


def _aggregate_two_components(status_a, status_b):
    base = _valid_input()
    selected = base.selection_coverage.selected_claims[0]
    product_a = replace(base.product_results[0], status=status_a)
    product_b = replace(
        _product_result(
            selected,
            base.selection_coverage,
            component_id=51,
        ),
        status=status_b,
    )
    data = assessment_aggregator.AssessmentAggregationInput(
        vulnerability_id=base.vulnerability_id,
        inventory_snapshot_id=base.inventory_snapshot_id,
        product_results=(product_a, product_b),
        claim_selection_results=base.claim_selection_results,
        selection_coverage=base.selection_coverage,
    )
    if (
        status_a is ProductEvaluationStatus.NOT_AFFECTED
        and status_b is ProductEvaluationStatus.NOT_AFFECTED
    ):
        assert data.selection_coverage.coverage_complete is True

    return assessment_aggregator.AssessmentAggregator().aggregate(data), product_a, product_b


@pytest.mark.parametrize(
    ("status_a", "status_b", "expected_status"),
    (
        (
            ProductEvaluationStatus.AFFECTED,
            ProductEvaluationStatus.NOT_AFFECTED,
            AssessmentStatus.AFFECTED,
        ),
        (
            ProductEvaluationStatus.AFFECTED,
            ProductEvaluationStatus.UNKNOWN,
            AssessmentStatus.AFFECTED,
        ),
        (
            ProductEvaluationStatus.AFFECTED,
            ProductEvaluationStatus.NEEDS_REVIEW,
            AssessmentStatus.AFFECTED,
        ),
        (
            ProductEvaluationStatus.NEEDS_REVIEW,
            ProductEvaluationStatus.NOT_AFFECTED,
            AssessmentStatus.NEEDS_REVIEW,
        ),
        (
            ProductEvaluationStatus.NEEDS_REVIEW,
            ProductEvaluationStatus.UNKNOWN,
            AssessmentStatus.NEEDS_REVIEW,
        ),
        (
            ProductEvaluationStatus.UNKNOWN,
            ProductEvaluationStatus.NOT_AFFECTED,
            AssessmentStatus.UNKNOWN,
        ),
        (
            ProductEvaluationStatus.UNKNOWN,
            ProductEvaluationStatus.UNKNOWN,
            AssessmentStatus.UNKNOWN,
        ),
        (
            ProductEvaluationStatus.NOT_AFFECTED,
            ProductEvaluationStatus.NOT_AFFECTED,
            AssessmentStatus.NOT_AFFECTED,
        ),
    ),
    ids=(
        "affected-plus-not-affected",
        "affected-plus-unknown",
        "affected-plus-needs-review",
        "needs-review-plus-not-affected",
        "needs-review-plus-unknown",
        "unknown-plus-not-affected",
        "unknown-plus-unknown",
        "not-affected-plus-not-affected",
    ),
)
def test_aggregate_status_preserves_each_component_result(
    status_a,
    status_b,
    expected_status,
):
    result, product_a, product_b = _aggregate_two_components(status_a, status_b)

    assert result.status is expected_status
    assert len(result.product_results) == 2

    results_by_component = {
        product_result.component.component_id: product_result
        for product_result in result.product_results
    }
    assert results_by_component[product_a.component.component_id] == product_a
    assert results_by_component[product_b.component.component_id] == product_b
    assert results_by_component[product_a.component.component_id].status is status_a
    assert results_by_component[product_b.component.component_id].status is status_b


def test_empty_product_results_aggregate_to_unknown_and_preserve_inputs():
    base = _valid_input()
    data = assessment_aggregator.AssessmentAggregationInput(
        vulnerability_id=base.vulnerability_id,
        inventory_snapshot_id=base.inventory_snapshot_id,
        product_results=(),
        claim_selection_results=base.claim_selection_results,
        selection_coverage=base.selection_coverage,
    )

    assert data.selection_coverage.coverage_complete is True
    assert data.selection_coverage.has_current_claims is True
    assert data.selection_coverage.significant_applicability_gap is False

    result = assessment_aggregator.AssessmentAggregator().aggregate(data)

    assert result.status is AssessmentStatus.UNKNOWN
    assert result.product_results == ()
    assert result.claim_selection_results == data.claim_selection_results
    assert result.selection_coverage is data.selection_coverage


def test_no_current_claims_aggregate_to_unknown_and_preserve_inputs():
    _, _, coverage, selections = _simple_coverage(
        status=SelectionStatus.COMPLETED_EMPTY
    )
    data = assessment_aggregator.AssessmentAggregationInput(
        vulnerability_id=VULNERABILITY_ID,
        inventory_snapshot_id=2,
        product_results=(),
        claim_selection_results=selections,
        selection_coverage=coverage,
    )

    assert data.selection_coverage.coverage_complete is True
    assert data.selection_coverage.has_current_claims is False
    assert data.selection_coverage.significant_applicability_gap is False
    assert all(not item.has_current_claims for item in data.claim_selection_results)

    result = assessment_aggregator.AssessmentAggregator().aggregate(data)

    assert result.status is AssessmentStatus.UNKNOWN
    assert result.product_results == ()
    assert result.claim_selection_results == data.claim_selection_results
    assert result.selection_coverage is data.selection_coverage


def test_incomplete_coverage_without_affected_aggregates_to_unknown():
    base = _valid_input()
    selected = _selected_claim()
    expectation = base.selection_coverage.entries[0].expectation
    second_expectation = replace(
        expectation,
        source_record_id=20,
        latest_revision_id=40,
        latest_revision_number=1,
    )
    coverage, selections = _coverage_and_selections(
        (expectation, second_expectation),
        {
            EXTRACTOR_A: {
                selected.source_record_id: _source_record(
                    selected.source_record_id,
                    selected.source_record_revision_id,
                    3,
                    status=SelectionStatus.SELECTED,
                    extraction_id=selected.extraction_id,
                    claims=(selected,),
                ),
                20: _source_record(20, 40, 1),
            }
        },
    )
    product = replace(
        _product_result(selected, coverage),
        status=ProductEvaluationStatus.UNKNOWN,
    )
    data = assessment_aggregator.AssessmentAggregationInput(
        vulnerability_id=VULNERABILITY_ID,
        inventory_snapshot_id=2,
        product_results=(product,),
        claim_selection_results=selections,
        selection_coverage=coverage,
    )

    assert data.selection_coverage.coverage_complete is False
    assert data.selection_coverage.has_current_claims is True
    assert data.selection_coverage.significant_applicability_gap is True
    assert all(
        result.status is not ProductEvaluationStatus.AFFECTED
        for result in data.product_results
    )

    result = assessment_aggregator.AssessmentAggregator().aggregate(data)

    assert result.status is AssessmentStatus.UNKNOWN
    assert result.product_results == data.product_results
    assert result.product_results[0].status is ProductEvaluationStatus.UNKNOWN
    assert result.claim_selection_results == data.claim_selection_results
    assert result.selection_coverage is data.selection_coverage
