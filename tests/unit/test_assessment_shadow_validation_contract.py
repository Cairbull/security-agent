"""Unit tests for the Stage 2 shadow validation module.

These tests are database-free: they cover the pure chain traversal, the
outcome classification matrix and the fail-closed validator wrapper with a
stub connection. Database-backed decision scenarios live in
``tests/integration/test_assessment_shadow_validation.py``.
"""

import pytest

from security_agent.assessment.shadow_validation import (
    ASSESSMENT_RESULT_ERROR,
    ASSESSMENT_RESULT_GUARD_SKIPPED,
    ASSESSMENT_RESULT_PERSISTED,
    ASSESSMENT_RESULT_UNCHANGED,
    CHAIN_STATUS_EMPTY,
    CHAIN_STATUS_HEAD,
    CHAIN_STATUS_INVALID,
    REASON_CHAIN_BRANCH,
    REASON_CHAIN_ROOT_MISSING_OR_AMBIGUOUS,
    REASON_NO_ASSESSMENT_FOR_SCOPE,
    REASON_SHADOW_VALIDATION_ERROR,
    SHADOW_ASSESS_DECISIONS,
    SHADOW_CRITICAL_OUTCOMES,
    SHADOW_DECISION_ASSESS_CHAIN_INVALID,
    SHADOW_DECISION_ASSESS_NO_RECEIPT,
    SHADOW_DECISION_ASSESS_VALIDATION_ERROR,
    SHADOW_DECISION_SKIP_UNCHANGED,
    SHADOW_OUTCOME_ASSESSMENT_ERROR_AFTER_WOULD_SKIP,
    SHADOW_OUTCOME_ASSESSMENT_FAILED,
    SHADOW_OUTCOME_CONSERVATIVE_MISS,
    SHADOW_OUTCOME_CORRECT_ASSESSMENT,
    SHADOW_OUTCOME_CORRECT_SKIP,
    SHADOW_OUTCOME_FALSE_SKIP,
    SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT,
    SHADOW_OUTCOME_GUARD_NOT_COMPARABLE,
    ShadowAssessmentValidator,
    ShadowValidationResult,
    build_shadow_candidate_diagnostics,
    classify_shadow_outcome,
    resolve_chain_head,
)


class _ExplodingConnection:
    """Connection stub whose every operation fails."""

    def execute(self, *_args, **_kwargs):
        raise RuntimeError("database access is not available in this unit test")


# ---------------------------------------------------------------------------
# Decision constant contract
# ---------------------------------------------------------------------------


def test_decision_strings_match_the_approved_taxonomy():
    from security_agent.assessment import shadow_validation

    assert SHADOW_DECISION_SKIP_UNCHANGED == "WOULD_SKIP_UNCHANGED"
    assert SHADOW_DECISION_ASSESS_NO_RECEIPT == "WOULD_ASSESS_NO_RECEIPT"
    assert (
        shadow_validation.SHADOW_DECISION_ASSESS_INVALID_RECEIPT
        == "WOULD_ASSESS_INVALID_RECEIPT"
    )
    assert (
        shadow_validation.SHADOW_DECISION_ASSESS_SEMANTICS_CHANGED
        == "WOULD_ASSESS_SEMANTICS_CHANGED"
    )
    assert (
        shadow_validation.SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED
        == "WOULD_ASSESS_DEPENDENCIES_CHANGED"
    )
    assert (
        shadow_validation.SHADOW_DECISION_ASSESS_INCOMPLETE_STATE
        == "WOULD_ASSESS_INCOMPLETE_STATE"
    )
    assert (
        SHADOW_DECISION_ASSESS_CHAIN_INVALID == "WOULD_ASSESS_CHAIN_INVALID"
    )
    assert (
        SHADOW_DECISION_ASSESS_VALIDATION_ERROR
        == "WOULD_ASSESS_VALIDATION_ERROR"
    )
    assert SHADOW_DECISION_SKIP_UNCHANGED not in SHADOW_ASSESS_DECISIONS
    assert len(SHADOW_ASSESS_DECISIONS) == 7


def test_critical_outcomes_are_exactly_the_two_proven_failures():
    assert SHADOW_CRITICAL_OUTCOMES == frozenset(
        {SHADOW_OUTCOME_FALSE_SKIP, SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT}
    )


# ---------------------------------------------------------------------------
# Pure chain traversal
# ---------------------------------------------------------------------------


def test_empty_rows_resolve_to_empty_status():
    resolution = resolve_chain_head(())
    assert resolution.status == CHAIN_STATUS_EMPTY
    assert resolution.head_assessment_id is None
    assert resolution.reason is None


def test_single_root_chain_resolves_to_that_root():
    resolution = resolve_chain_head([(7, None)])
    assert resolution.status == CHAIN_STATUS_HEAD
    assert resolution.head_assessment_id == 7
    assert resolution.reason is None


def test_linear_chain_with_multiple_superseded_assessments_resolves_to_head():
    resolution = resolve_chain_head([(1, None), (2, 1), (3, 2), (4, 3)])
    assert resolution.status == CHAIN_STATUS_HEAD
    assert resolution.head_assessment_id == 4


def test_rootless_cycle_is_invalid_and_never_skippable():
    resolution = resolve_chain_head([(1, 2), (2, 1)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.head_assessment_id is None
    assert resolution.reason == REASON_CHAIN_ROOT_MISSING_OR_AMBIGUOUS


def test_multiple_roots_are_invalid_and_never_skippable():
    resolution = resolve_chain_head([(1, None), (2, None)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.head_assessment_id is None
    assert resolution.reason == REASON_CHAIN_ROOT_MISSING_OR_AMBIGUOUS


def test_branching_chain_is_invalid_and_never_skippable():
    resolution = resolve_chain_head([(1, None), (2, 1), (3, 1)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.head_assessment_id is None
    assert resolution.reason == REASON_CHAIN_BRANCH


def test_chain_rows_with_malformed_ids_are_strictly_rejected():
    # The canonical resolver rejects malformed rows instead of coercing them:
    # a shadow-invalid chain is never skip-eligible.
    for rows in (
        [("5", None)],
        [(1, None), ("2", 1)],
        [(1, "1")],
        [(True, None)],
    ):
        resolution = resolve_chain_head(rows)
        assert resolution.status == CHAIN_STATUS_INVALID
        assert resolution.head_assessment_id is None
        assert resolution.reason == "chain_malformed_id"


# ---------------------------------------------------------------------------
# Outcome classification: the full 2x4 matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("assessment_outcome", "expected"),
    [
        (ASSESSMENT_RESULT_PERSISTED, SHADOW_OUTCOME_FALSE_SKIP),
        (ASSESSMENT_RESULT_UNCHANGED, SHADOW_OUTCOME_CORRECT_SKIP),
        (ASSESSMENT_RESULT_GUARD_SKIPPED, SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT),
        (ASSESSMENT_RESULT_ERROR, SHADOW_OUTCOME_ASSESSMENT_ERROR_AFTER_WOULD_SKIP),
    ],
)
def test_skip_prediction_classification(assessment_outcome, expected):
    assert (
        classify_shadow_outcome(SHADOW_DECISION_SKIP_UNCHANGED, assessment_outcome)
        == expected
    )


@pytest.mark.parametrize(
    "assess_decision",
    sorted(SHADOW_ASSESS_DECISIONS),
)
@pytest.mark.parametrize(
    ("assessment_outcome", "expected"),
    [
        (ASSESSMENT_RESULT_PERSISTED, SHADOW_OUTCOME_CORRECT_ASSESSMENT),
        (ASSESSMENT_RESULT_UNCHANGED, SHADOW_OUTCOME_CONSERVATIVE_MISS),
        (ASSESSMENT_RESULT_GUARD_SKIPPED, SHADOW_OUTCOME_GUARD_NOT_COMPARABLE),
        (ASSESSMENT_RESULT_ERROR, SHADOW_OUTCOME_ASSESSMENT_FAILED),
    ],
)
def test_assess_prediction_classification(assess_decision, assessment_outcome, expected):
    assert classify_shadow_outcome(assess_decision, assessment_outcome) == expected


def test_classification_separates_review_finding_from_critical_failures():
    error_after_skip = classify_shadow_outcome(
        SHADOW_DECISION_SKIP_UNCHANGED, ASSESSMENT_RESULT_ERROR
    )
    assert (
        error_after_skip == SHADOW_OUTCOME_ASSESSMENT_ERROR_AFTER_WOULD_SKIP
    )
    assert error_after_skip not in SHADOW_CRITICAL_OUTCOMES
    assert error_after_skip != SHADOW_OUTCOME_FALSE_SKIP
    assert error_after_skip != SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT


@pytest.mark.parametrize("decision", [SHADOW_DECISION_SKIP_UNCHANGED, "WOULD_ASSESS_X"])
def test_classification_rejects_unknown_outcomes(decision):
    with pytest.raises(ValueError):
        classify_shadow_outcome(decision, "nonsense")


# ---------------------------------------------------------------------------
# Fail-closed wrapper
# ---------------------------------------------------------------------------


def test_validator_never_raises_and_fails_closed_to_an_assess_decision():
    result = ShadowAssessmentValidator().validate(
        _ExplodingConnection(), vulnerability_id=1, inventory_snapshot_id=1
    )
    assert isinstance(result, ShadowValidationResult)
    assert result.decision == SHADOW_DECISION_ASSESS_VALIDATION_ERROR
    assert result.decision in SHADOW_ASSESS_DECISIONS
    assert result.reasons == (REASON_SHADOW_VALIDATION_ERROR,)
    assert result.decision != SHADOW_DECISION_SKIP_UNCHANGED
    assert result.validation_duration_ms >= 0.0


def test_diagnostics_projection_counts_changed_owners():
    validation = ShadowValidationResult(
        decision=SHADOW_DECISION_SKIP_UNCHANGED,
        reasons=(),
        chain_head_assessment_id=3,
        receipt_id=9,
        receipt_manifest_digest="a" * 64,
        current_manifest_digest="a" * 64,
        semantics_match=True,
        changed_owners=(),
        validation_duration_ms=1.5,
    )
    diagnostics = build_shadow_candidate_diagnostics(
        validation,
        vulnerability_id=5,
        inventory_snapshot_id=6,
        comparison=SHADOW_OUTCOME_CORRECT_SKIP,
    )
    assert diagnostics.vulnerability_id == 5
    assert diagnostics.inventory_snapshot_id == 6
    assert diagnostics.chain_head_assessment_id == 3
    assert diagnostics.receipt_id == 9
    assert diagnostics.decision == SHADOW_DECISION_SKIP_UNCHANGED
    assert diagnostics.reasons == ()
    assert diagnostics.semantics_match is True
    assert diagnostics.changed_owner_count == 0
    assert diagnostics.validation_duration_ms == 1.5
    assert diagnostics.comparison == SHADOW_OUTCOME_CORRECT_SKIP


def test_no_assessment_for_scope_reason_is_reserved_for_empty_chains():
    # The reason constant exists for the EMPTY chain mapping; an invalid
    # chain must never carry it.
    resolution = resolve_chain_head([(1, 2), (2, 1)])
    assert resolution.reason == REASON_CHAIN_ROOT_MISSING_OR_AMBIGUOUS
    assert resolution.reason != REASON_NO_ASSESSMENT_FOR_SCOPE