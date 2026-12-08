from dataclasses import FrozenInstanceError

import pytest

from security_agent.assessment.claim_evaluation import ClaimOutcome
from security_agent.assessment.selection import (
    ClaimSelectionResult,
    SelectedClaim,
    SelectionReason,
    SelectionStatus,
    SourceRecordSelectionResult,
)
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole,
    CoverageSignificance,
    ExtractorApplicability,
    SelectionCoverage,
    SelectionCoverageStatus,
    SourceExtractorExpectation,
    build_selection_coverage,
)
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)


def _draft(locator="/match/0", *, vendor="vendor", product="product"):
    return AffectedProductClaimDraft(
        vendor=vendor,
        product=product,
        vulnerable=True,
        cpe_2_3=None,
        ecosystem=None,
        package_identifier=None,
        version_scheme="semver",
        version_expression=None,
        lower_version="1.0",
        lower_inclusive=True,
        upper_version="2.0",
        upper_inclusive=False,
        fixed_versions=None,
        parser_status=ClaimParserStatus.PARSED,
        source_locator=locator,
        configuration_context={},
    )


def _claim(claim_id, source_id, revision_id, extraction_id, vulnerability_id=10):
    return SelectedClaim(
        claim_id,
        vulnerability_id,
        source_id,
        revision_id,
        extraction_id,
        _draft("/match/{}".format(claim_id)),
    )


def _selection(source_id, revision_id, revision_number, code, version, *, extraction_id=50, claims=(), status=None):
    if status is None:
        status = SelectionStatus.SELECTED if claims else SelectionStatus.COMPLETED_EMPTY
    if status is SelectionStatus.MISSING_EXTRACTION:
        selected_extraction_id = None
        reason = SelectionReason.EXTRACTION_MISSING
        complete = False
        claims = ()
    elif status is SelectionStatus.COMPLETED_EMPTY:
        selected_extraction_id = extraction_id
        reason = SelectionReason.EXTRACTION_COMPLETED_EMPTY
        complete = True
        claims = ()
    else:
        selected_extraction_id = extraction_id
        reason = SelectionReason.EXTRACTION_SELECTED
        complete = True
    record = SourceRecordSelectionResult(
        source_record_id=source_id,
        latest_revision_id=revision_id,
        latest_revision_number=revision_number,
        selected_extraction_id=selected_extraction_id,
        selection_status=status,
        selection_reason=reason,
        selected_claims=tuple(claims),
        selection_complete=complete,
        has_current_claims=bool(claims),
    )
    return ClaimSelectionResult(10, code, version, (record,), complete, bool(claims))


def _expectation(
    source_id=20,
    *,
    source_code="nvd",
    revision_id=30,
    revision_number=2,
    code="nvd-cpe",
    version="1",
    role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
    applicability=ExtractorApplicability.APPLICABLE,
):
    if applicability is ExtractorApplicability.INAPPLICABLE:
        code, version, role = "nvd-cpe", "1", role
    return SourceExtractorExpectation(
        source_record_id=source_id,
        source_code=source_code,
        latest_revision_id=revision_id,
        latest_revision_number=revision_number,
        applicability=applicability,
        extractor_code=code,
        extractor_version=version,
        semantic_role=role,
    )


def _coverage(expectations, results):
    return build_selection_coverage(
        vulnerability_id=10,
        assessment_policy_version="assessment-policy-v1",
        expectations=expectations,
        selection_results=results,
    )


def test_selected_completed_empty_and_missing_are_distinct_and_immutable():
    selected_claim = _claim(1, 20, 30, 50)
    expectations = (
        _expectation(source_id=20),
        _expectation(source_id=21, source_code="cisa", code="cisa-kev", role=ClaimSemanticRole.CONTEXTUAL_EVIDENCE),
        _expectation(source_id=22, source_code="nginx", code="nginx", role=ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION),
    )
    results = (
        _selection(20, 30, 2, "nvd-cpe", "1", claims=(selected_claim,)),
        _selection(21, 31, 3, "cisa-kev", "1", status=SelectionStatus.COMPLETED_EMPTY),
        _selection(22, 32, 4, "nginx", "1", status=SelectionStatus.MISSING_EXTRACTION),
    )
    # Each selection result represents the matching SourceRecord; expectations
    # provide the exact revision number/source metadata to validate it.
    expectations = (
        expectations[0],
        _expectation(source_id=21, source_code="cisa", revision_id=31, revision_number=3, code="cisa-kev", role=ClaimSemanticRole.CONTEXTUAL_EVIDENCE),
        _expectation(source_id=22, source_code="nginx", revision_id=32, revision_number=4, code="nginx", role=ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION),
    )
    coverage = _coverage(expectations, results)
    assert [entry.selection_status for entry in coverage.entries] == [
        SelectionCoverageStatus.SELECTED,
        SelectionCoverageStatus.COMPLETED_EMPTY,
        SelectionCoverageStatus.MISSING_EXTRACTION,
    ]
    assert coverage.coverage_complete is False
    assert coverage.has_current_claims is True
    assert coverage.entries[1].selection_complete is True
    assert coverage.entries[1].significance is CoverageSignificance.NONE
    assert coverage.entries[2].significance is CoverageSignificance.SIGNIFICANT_APPLICABILITY_GAP
    with pytest.raises(FrozenInstanceError):
        coverage.coverage_complete = True


def test_missing_contextual_extraction_does_not_change_supported_verdict():
    expectation = _expectation(role=ClaimSemanticRole.CONTEXTUAL_EVIDENCE)
    coverage = _coverage(
        (expectation,),
        (_selection(20, 30, 2, "nvd-cpe", "1", status=SelectionStatus.MISSING_EXTRACTION),),
    )
    assert coverage.coverage_complete is False
    assert coverage.entries[0].significance is CoverageSignificance.CONTEXTUAL_GAP
    assert coverage.apply_missing_extraction_policy(ClaimOutcome.AFFECTED) is ClaimOutcome.AFFECTED
    assert coverage.apply_missing_extraction_policy(ClaimOutcome.NOT_AFFECTED) is ClaimOutcome.NOT_AFFECTED


@pytest.mark.parametrize("outcome", [ClaimOutcome.AFFECTED, ClaimOutcome.NOT_AFFECTED])
def test_missing_applicability_extraction_downgrades_definitive_outcome(outcome):
    coverage = _coverage(
        (_expectation(),),
        (_selection(20, 30, 2, "nvd-cpe", "1", status=SelectionStatus.MISSING_EXTRACTION),),
    )
    assert coverage.entries[0].significance is CoverageSignificance.SIGNIFICANT_APPLICABILITY_GAP
    assert coverage.apply_missing_extraction_policy(outcome) is ClaimOutcome.UNKNOWN


def test_other_claims_and_different_source_code_do_not_prove_independence():
    missing = _expectation(source_id=20, source_code="nvd")
    other_claim = _claim(2, 21, 31, 51)
    other = _expectation(source_id=21, source_code="cisa", revision_id=31, revision_number=3, code="cisa-kev", role=ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION)
    coverage = _coverage(
        (missing, other),
        (
            _selection(20, 30, 2, "nvd-cpe", "1", status=SelectionStatus.MISSING_EXTRACTION),
            _selection(21, 31, 3, "cisa-kev", "1", extraction_id=51, claims=(other_claim,)),
        ),
    )
    assert coverage.has_current_claims is True
    assert coverage.significant_applicability_gap is True
    assert coverage.apply_missing_extraction_policy(ClaimOutcome.AFFECTED) is ClaimOutcome.UNKNOWN


def test_unresolved_expectation_is_incomplete_and_significant_for_any_role():
    expectation = _expectation(
        applicability=ExtractorApplicability.UNRESOLVED,
        role=ClaimSemanticRole.CONTEXTUAL_EVIDENCE,
    )
    coverage = _coverage((expectation,), ())
    assert coverage.coverage_complete is False
    assert coverage.entries[0].selection_status is SelectionCoverageStatus.INCOMPLETE
    assert coverage.entries[0].significance is CoverageSignificance.SIGNIFICANT_APPLICABILITY_GAP
    assert coverage.apply_missing_extraction_policy(ClaimOutcome.NOT_AFFECTED) is ClaimOutcome.UNKNOWN


def test_inapplicable_expectation_is_complete_and_does_not_add_uncertainty():
    expectation = _expectation(applicability=ExtractorApplicability.INAPPLICABLE)
    coverage = _coverage((expectation,), ())
    assert coverage.coverage_complete is True
    assert coverage.has_current_claims is False
    assert coverage.entries[0].selection_status is SelectionCoverageStatus.INAPPLICABLE
    assert coverage.apply_missing_extraction_policy(ClaimOutcome.AFFECTED) is ClaimOutcome.AFFECTED


def test_completed_empty_applicability_does_not_prove_not_affected():
    coverage = _coverage(
        (_expectation(),),
        (_selection(20, 30, 2, "nvd-cpe", "1", status=SelectionStatus.COMPLETED_EMPTY),),
    )
    assert coverage.coverage_complete is True
    assert coverage.has_current_claims is False
    assert coverage.entries[0].significance is CoverageSignificance.NONE
    assert coverage.apply_missing_extraction_policy(ClaimOutcome.UNKNOWN) is ClaimOutcome.UNKNOWN


def test_empty_selection_coverage_cannot_be_marked_complete():
    coverage = SelectionCoverage(
        vulnerability_id=10,
        assessment_policy_version="assessment-policy-v1",
        entries=(),
        coverage_complete=False,
        has_current_claims=False,
    )

    assert coverage.coverage_complete is False
    assert coverage.has_current_claims is False

    with pytest.raises(ValueError, match="coverage_complete"):
        SelectionCoverage(
            vulnerability_id=10,
            assessment_policy_version="assessment-policy-v1",
            entries=(),
            coverage_complete=True,
            has_current_claims=False,
        )


def test_empty_expectations_build_incomplete_coverage():
    coverage = _coverage((), ())

    assert coverage.entries == ()
    assert coverage.coverage_complete is False
    assert coverage.has_current_claims is False


def test_completed_empty_is_a_complete_selection_coverage_entry():
    coverage = _coverage(
        (_expectation(),),
        (_selection(20, 30, 2, "nvd-cpe", "1", status=SelectionStatus.COMPLETED_EMPTY),),
    )

    assert coverage.coverage_complete is True
    assert coverage.has_current_claims is False
    assert coverage.entries[0].selection_status is SelectionCoverageStatus.COMPLETED_EMPTY


def test_missing_extraction_makes_selection_coverage_incomplete():
    coverage = _coverage(
        (_expectation(),),
        (_selection(20, 30, 2, "nvd-cpe", "1", status=SelectionStatus.MISSING_EXTRACTION),),
    )

    assert coverage.coverage_complete is False
    assert coverage.entries[0].selection_status is SelectionCoverageStatus.MISSING_EXTRACTION


def test_unresolved_expectation_makes_selection_coverage_incomplete():
    coverage = _coverage((_unresolved_expectation(20),), ())

    assert coverage.coverage_complete is False
    assert coverage.entries[0].selection_status is SelectionCoverageStatus.INCOMPLETE


def test_multiple_extractors_for_one_source_remain_separate_and_order_independent():
    claim_a = _claim(3, 20, 30, 50)
    claim_b = _claim(4, 20, 30, 51)
    nvd = _expectation()
    nginx = _expectation(code="nginx-products", version="2", role=ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION)
    results = (
        _selection(20, 30, 2, "nvd-cpe", "1", extraction_id=50, claims=(claim_a,)),
        _selection(20, 30, 2, "nginx-products", "2", extraction_id=51, claims=(claim_b,)),
    )
    first = _coverage((nvd, nginx), results)
    second = _coverage((nginx, nvd), tuple(reversed(results)))
    assert first == second
    assert len(first.entries) == 2
    assert {entry.expectation.extractor_code: entry.selected_extraction_id for entry in first.entries} == {
        "nvd-cpe": 50,
        "nginx-products": 51,
    }
    assert {claim.claim_id for claim in first.selected_claims} == {3, 4}


def test_duplicate_expectation_and_duplicate_selection_pair_are_rejected():
    expectation = _expectation()
    result = _selection(20, 30, 2, "nvd-cpe", "1", status=SelectionStatus.COMPLETED_EMPTY)
    with pytest.raises(ValueError, match="duplicate.*expectation"):
        _coverage((expectation, expectation), (result,))
    with pytest.raises(ValueError, match="duplicate ClaimSelectionResult"):
        _coverage((expectation,), (result, result))
    with pytest.raises(ValueError, match="no applicable expectation"):
        _coverage(
            (_expectation(code="other"),),
            (_selection(20, 30, 2, "nvd-cpe", "1", status=SelectionStatus.COMPLETED_EMPTY),),
        )


def test_selection_provenance_mismatches_are_rejected():
    expectation = _expectation()
    claim = _claim(5, 20, 30, 50)
    wrong_revision = _selection(20, 31, 2, "nvd-cpe", "1", claims=(
        _claim(6, 20, 31, 50),
    ))
    with pytest.raises(ValueError, match="latest Revision"):
        _coverage((expectation,), (wrong_revision,))
    wrong_extractor_claim = _claim(7, 20, 30, 99)
    # The selected result DTO itself rejects a Claim from a different extraction.
    with pytest.raises(ValueError, match="belong to this record"):
        _selection(20, 30, 2, "nvd-cpe", "1", claims=(wrong_extractor_claim,))
    assert claim.claim_id == 5


def test_invalid_expectation_values_are_rejected():
    with pytest.raises(ValueError):
        _expectation(source_id=0)
    with pytest.raises(TypeError):
        SourceExtractorExpectation(20, "nvd", 30, 2, ExtractorApplicability.APPLICABLE, "x", "1", None)
    with pytest.raises(ValueError):
        SourceExtractorExpectation(20, "nvd", 30, 2, ExtractorApplicability.UNRESOLVED, "x", None, None)


def _unresolved_expectation(source_record_id):
    return SourceExtractorExpectation(
        source_record_id=source_record_id,
        source_code="unknown_source",
        latest_revision_id=100 + source_record_id,
        latest_revision_number=1,
        applicability=ExtractorApplicability.UNRESOLVED,
        extractor_code=None,
        extractor_version=None,
        semantic_role=None,
    )


def test_unresolved_expectations_without_extractor_pair_are_keyed_by_source_record():
    first = _unresolved_expectation(20)
    second = _unresolved_expectation(21)

    coverage = _coverage((first, second), ())

    assert first.key == (20, None, None)
    assert second.key == (21, None, None)
    assert len(coverage.entries) == 2
    assert [entry.expectation.source_record_id for entry in coverage.entries] == [20, 21]


def test_unresolved_and_configured_expectations_for_same_source_sort_deterministically():
    unresolved = _unresolved_expectation(20)
    configured = _expectation(source_id=20)
    result = _selection(
        20,
        30,
        2,
        "nvd-cpe",
        "1",
        status=SelectionStatus.COMPLETED_EMPTY,
    )

    first = _coverage((configured, unresolved), (result,))
    second = _coverage((unresolved, configured), (result,))

    assert first == second
    assert len(first.entries) == 2
    assert [entry.expectation.key for entry in first.entries] == [
        (20, None, None),
        (20, "nvd-cpe", "1"),
    ]


def test_identical_unresolved_expectations_for_same_source_are_duplicates():
    expectation = _unresolved_expectation(20)

    with pytest.raises(ValueError, match="duplicate.*expectation"):
        _coverage((expectation, expectation), ())


def test_configured_expectation_duplicate_detection_and_applicability_states_remain():
    applicable = _expectation(source_id=20)
    inapplicable = _expectation(
        source_id=21,
        source_code="cisa",
        applicability=ExtractorApplicability.INAPPLICABLE,
    )

    coverage = _coverage((applicable, inapplicable), ())

    assert applicable.key == (20, "nvd-cpe", "1")
    assert inapplicable.key == (21, "nvd-cpe", "1")
    assert [entry.selection_status for entry in coverage.entries] == [
        SelectionCoverageStatus.INCOMPLETE,
        SelectionCoverageStatus.INAPPLICABLE,
    ]
    with pytest.raises(ValueError, match="duplicate.*expectation"):
        _coverage((applicable, applicable), ())

