from dataclasses import replace

import pytest

from security_agent import assessment
from security_agent.assessment.assessment_aggregator import (
    AssessmentAggregationInput,
    AssessmentEvaluationResult,
)
from security_agent.assessment.claim_evaluation import (
    ApplicabilityTruth,
    ClaimApplicabilityResult,
    ClaimData,
    ClaimDecisionBasis,
    ClaimEvaluationResult,
    ClaimOutcome,
    InventoryComponentRef,
    InventoryPresence,
    InventoryVersionSource,
    ClaimVersionEvaluationResult,
    VersionScopeOutcome,
)
from security_agent.assessment.claim_selection import ClaimSelectionResult
from security_agent.assessment.claim_source_context import ClaimSourceContext
from security_agent.assessment.claim_version_scope import (
    ClaimVersionScope,
    ScopeKind,
    VersionDomain,
)
from security_agent.assessment.condition_evaluation import (
    ClaimConditionContextResult,
    ConditionLeafResult,
    ConditionStructure,
    ConditionTruth,
    ExpressionCompleteness,
)
from security_agent.assessment.product_evaluation import (
    ClaimDisposition,
    ProductEvaluationResult,
    ProductEvaluationStatus,
    ProductRelevance,
)
from security_agent.assessment.product_matching import (
    ProductMatchMethod,
    ProductMatchOutcome,
    ProductMatchReason,
    ProductMatchResult,
)
from security_agent.assessment.selection import (
    SelectedClaim,
    SelectionReason,
    SelectionStatus,
    SourceRecordSelectionResult,
)
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole,
    CoverageSignificance,
    ExtractorApplicability,
    ExtractorCoverageResult,
    SelectionCoverage,
    SelectionCoverageStatus,
    SourceExtractorExpectation,
    build_selection_coverage,
)
from security_agent.assessment.status import AssessmentStatus
from security_agent.assessment.version_comparison import VersionValue
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)


VULNERABILITY_ID = 1
SNAPSHOT_ID = 2
SOURCE_CODE = "test_source"
EXTRACTOR_A = ("extractor-a", "1")
APPLICABILITY_ROLE = ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION


def _selected_claim(
    claim_id=101,
    *,
    vulnerability_id=VULNERABILITY_ID,
    source_record_id=10,
    revision_id=20,
    extraction_id=30,
    locator=None,
    product="product",
):
    locator = locator or "/claims/{}".format(claim_id)
    draft = AffectedProductClaimDraft(
        vendor="vendor",
        product=product,
        vulnerable=True,
        cpe_2_3=None,
        ecosystem=None,
        package_identifier=None,
        version_scheme=None,
        version_expression=None,
        lower_version=None,
        lower_inclusive=None,
        upper_version=None,
        upper_inclusive=None,
        fixed_versions=None,
        parser_status=ClaimParserStatus.PARSED,
        source_locator=locator,
        configuration_context={},
    )
    return SelectedClaim(
        claim_id,
        vulnerability_id,
        source_record_id,
        revision_id,
        extraction_id,
        draft,
    )


def _source_record(
    source_record_id,
    revision_id,
    revision_number,
    *,
    status=SelectionStatus.MISSING_EXTRACTION,
    extraction_id=None,
    claims=(),
):
    reason = {
        SelectionStatus.SELECTED: SelectionReason.EXTRACTION_SELECTED,
        SelectionStatus.COMPLETED_EMPTY: SelectionReason.EXTRACTION_COMPLETED_EMPTY,
        SelectionStatus.MISSING_EXTRACTION: SelectionReason.EXTRACTION_MISSING,
    }[status]
    complete = status is not SelectionStatus.MISSING_EXTRACTION
    return SourceRecordSelectionResult(
        source_record_id=source_record_id,
        latest_revision_id=revision_id,
        latest_revision_number=revision_number,
        selected_extraction_id=extraction_id,
        selection_status=status,
        selection_reason=reason,
        selected_claims=tuple(claims),
        selection_complete=complete,
        has_current_claims=bool(claims),
    )


def _coverage_and_selections(expectations, records_by_pair):
    expectations = tuple(expectations)
    selection_results = []
    source_ids = sorted({item.source_record_id for item in expectations})
    revision_by_source = {
        item.source_record_id: (item.latest_revision_id, item.latest_revision_number)
        for item in expectations
    }
    for (extractor_code, extractor_version), selected_records in records_by_pair.items():
        source_records = []
        for source_id in source_ids:
            revision_id, revision_number = revision_by_source[source_id]
            record = selected_records.get(source_id)
            if record is None:
                record = _source_record(source_id, revision_id, revision_number)
            source_records.append(record)
        selection_results.append(
            ClaimSelectionResult(
                vulnerability_id=VULNERABILITY_ID,
                extractor_code=extractor_code,
                extractor_version=extractor_version,
                source_records=tuple(source_records),
                selection_complete=all(item.selection_complete for item in source_records),
                has_current_claims=any(item.has_current_claims for item in source_records),
            )
        )
    coverage = build_selection_coverage(
        vulnerability_id=VULNERABILITY_ID,
        assessment_policy_version="policy-v1",
        expectations=expectations,
        selection_results=selection_results,
    )
    return coverage, tuple(selection_results)


def _simple_coverage(*, status=SelectionStatus.SELECTED, policy="policy-v1"):
    selected = _selected_claim()
    expectation = SourceExtractorExpectation(
        selected.source_record_id,
        SOURCE_CODE,
        selected.source_record_revision_id,
        3,
        ExtractorApplicability.APPLICABLE,
        *EXTRACTOR_A,
        APPLICABILITY_ROLE,
    )
    row = _source_record(
        selected.source_record_id,
        selected.source_record_revision_id,
        3,
        status=status,
        extraction_id=selected.extraction_id if status is not SelectionStatus.MISSING_EXTRACTION else None,
        claims=(selected,) if status is SelectionStatus.SELECTED else (),
    )
    result = ClaimSelectionResult(
        VULNERABILITY_ID,
        *EXTRACTOR_A,
        (row,),
        row.selection_complete,
        row.has_current_claims,
    )
    coverage = build_selection_coverage(
        vulnerability_id=VULNERABILITY_ID,
        assessment_policy_version=policy,
        expectations=(expectation,),
        selection_results=(result,),
    )
    return selected, expectation, coverage, (result,)


def _simple_coverage_for_claim(selected):
    expectation = SourceExtractorExpectation(
        selected.source_record_id,
        SOURCE_CODE,
        selected.source_record_revision_id,
        3,
        ExtractorApplicability.APPLICABLE,
        *EXTRACTOR_A,
        APPLICABILITY_ROLE,
    )
    row = _source_record(
        selected.source_record_id,
        selected.source_record_revision_id,
        3,
        status=SelectionStatus.SELECTED,
        extraction_id=selected.extraction_id,
        claims=(selected,),
    )
    result = ClaimSelectionResult(
        selected.vulnerability_id,
        *EXTRACTOR_A,
        (row,),
        True,
        True,
    )
    coverage = build_selection_coverage(
        vulnerability_id=selected.vulnerability_id,
        assessment_policy_version="policy-v1",
        expectations=(expectation,),
        selection_results=(result,),
    )
    return coverage, (result,)


def _product_result(
    selected,
    coverage,
    *,
    component_id=50,
    snapshot_id=SNAPSHOT_ID,
    disposition_claim=None,
    semantic_role=None,
    product_result_vulnerability_id=None,
):
    component = InventoryComponentRef(component_id, "nginx", False, snapshot_id)
    source_id = selected.source_record_id
    revision_id = selected.source_record_revision_id
    extraction_id = selected.extraction_id
    claim_for_eval = disposition_claim or selected
    leaf = ConditionLeafResult(
        0,
        0,
        0,
        claim_for_eval.claim.source_locator,
        claim_for_eval.claim_id,
        claim_for_eval.vulnerability_id,
        claim_for_eval.source_record_id,
        claim_for_eval.source_record_revision_id,
        claim_for_eval.extraction_id,
        component_id,
        "nginx",
        False,
        ConditionTruth.TRUE,
        "exact_source_locator",
    )
    condition = ClaimConditionContextResult(
        claim_for_eval.claim_id,
        component_id,
        "nginx",
        False,
        claim_for_eval.vulnerability_id,
        claim_for_eval.source_record_id,
        claim_for_eval.source_record_revision_id,
        claim_for_eval.extraction_id,
        0,
        leaf,
        ConditionTruth.TRUE,
        ConditionTruth.TRUE,
        ConditionTruth.TRUE,
        ExpressionCompleteness.COMPLETE,
        "fixture",
        "fixture",
        ConditionStructure.SOURCE_TREE,
    )
    match = ProductMatchResult(
        ProductMatchOutcome.MATCH,
        ProductMatchMethod.EXPLICIT_ALIAS,
        ProductMatchReason.MATCH_EXPLICIT_ALIAS,
        "fixture match",
    )
    applicability = ClaimApplicabilityResult(
        ClaimData(claim_for_eval),
        component,
        claim_for_eval.source_record_id,
        claim_for_eval.source_record_revision_id,
        claim_for_eval.extraction_id,
        claim_for_eval.claim.source_locator,
        match,
        ClaimVersionEvaluationResult(
            VersionScopeOutcome.WITHIN_SCOPE,
            VersionValue("1", "test"),
            InventoryVersionSource.PACKAGE,
            (),
            "fixture",
            "fixture",
        ),
        ApplicabilityTruth.TRUE,
        "fixture",
        "fixture",
        InventoryPresence.PRESENT,
    )
    evaluation = ClaimEvaluationResult(
        claim_for_eval.claim_id,
        component_id,
        "nginx",
        False,
        ClaimOutcome.AFFECTED,
        ClaimDecisionBasis.SOURCE_APPLICABILITY_ASSERTION,
        None,
        applicability,
        condition,
        "fixture",
        "fixture",
    )
    expectation = next(
        entry.expectation
        for entry in coverage.entries
        if selected in entry.selected_claims
    )
    role = semantic_role or expectation.semantic_role
    scope = ClaimVersionScope(
        claim_for_eval.claim_id,
        ScopeKind.UNSPECIFIED,
        VersionDomain.UNKNOWN,
        None,
        None,
        None,
        None,
        None,
        None,
        expectation.source_code,
        claim_for_eval.source_record_id,
        claim_for_eval.source_record_revision_id,
        claim_for_eval.extraction_id,
        expectation.extractor_code,
        expectation.extractor_version,
        claim_for_eval.claim.source_locator,
        coverage.assessment_policy_version,
        None,
        "no_version_assertion",
        (),
    )
    disposition = ClaimDisposition(
        claim_for_eval.claim_id,
        ProductRelevance.RELEVANT,
        role,
        ClaimOutcome.AFFECTED,
        ClaimDecisionBasis.SOURCE_APPLICABILITY_ASSERTION,
        True,
        "affected",
        "fixture",
        scope,
        evaluation,
    )
    return ProductEvaluationResult(
        vulnerability_id=product_result_vulnerability_id or coverage.vulnerability_id,
        component=component,
        status=ProductEvaluationStatus.AFFECTED,
        claim_dispositions=(disposition,),
        pairwise_interactions=(),
        selection_coverage=coverage,
        reason_codes=("affected",),
        explanation="Affected fixture result.",
        assessment_policy_version=coverage.assessment_policy_version,
    )


def _valid_input():
    selected, _, coverage, selections = _simple_coverage()
    result = _product_result(selected, coverage)
    return AssessmentAggregationInput(
        VULNERABILITY_ID,
        SNAPSHOT_ID,
        (result,),
        selections,
        coverage,
    )


def test_aggregation_dtos_are_exported_by_assessment_package():
    assert assessment.AssessmentAggregationInput is AssessmentAggregationInput
    assert assessment.AssessmentEvaluationResult is AssessmentEvaluationResult


def test_valid_single_snapshot_inputs_and_same_claims_across_components():
    data = _valid_input()
    second = _product_result(
        data.selection_coverage.selected_claims[0],
        data.selection_coverage,
        component_id=51,
    )

    result = AssessmentAggregationInput(
        VULNERABILITY_ID,
        SNAPSHOT_ID,
        (second, data.product_results[0]),
        data.claim_selection_results,
        data.selection_coverage,
    )

    assert [item.component.component_id for item in result.product_results] == [50, 51]
    assert all(
        tuple(disposition.claim_id for disposition in item.claim_dispositions) == (101,)
        for item in result.product_results
    )


def test_multiple_sources_and_extractor_pairs_include_empty_missing_inapplicable_and_unresolved():
    claim_a = _selected_claim(101, source_record_id=10, revision_id=20, extraction_id=30)
    expectations = (
        SourceExtractorExpectation(10, "source-a", 20, 3, ExtractorApplicability.APPLICABLE, *EXTRACTOR_A, APPLICABILITY_ROLE),
        SourceExtractorExpectation(20, "source-b", 40, 7, ExtractorApplicability.APPLICABLE, "extractor-b", "2", APPLICABILITY_ROLE),
        SourceExtractorExpectation(30, "source-c", 60, 5, ExtractorApplicability.APPLICABLE, "extractor-d", "4", APPLICABILITY_ROLE),
        SourceExtractorExpectation(40, "source-d", 80, 2, ExtractorApplicability.INAPPLICABLE, "extractor-c", "1", ClaimSemanticRole.CONTEXTUAL_EVIDENCE),
    )
    pair_a = {
        10: _source_record(10, 20, 3, status=SelectionStatus.SELECTED, extraction_id=30, claims=(claim_a,)),
        20: _source_record(20, 40, 7),
        30: _source_record(30, 60, 5),
        40: _source_record(40, 80, 2),
    }
    pair_b = {
        10: _source_record(10, 20, 3),
        20: _source_record(20, 40, 7, status=SelectionStatus.COMPLETED_EMPTY, extraction_id=41),
        30: _source_record(30, 60, 5),
        40: _source_record(40, 80, 2),
    }
    pair_d = {
        10: _source_record(10, 20, 3),
        20: _source_record(20, 40, 7),
        30: _source_record(30, 60, 5),
        40: _source_record(40, 80, 2),
    }
    coverage, selections = _coverage_and_selections(
        expectations,
        {EXTRACTOR_A: pair_a, ("extractor-b", "2"): pair_b, ("extractor-d", "4"): pair_d},
    )
    product = _product_result(claim_a, coverage)

    result = AssessmentAggregationInput(1, 2, (product,), selections, coverage)

    states = {entry.selection_status for entry in result.selection_coverage.entries}
    assert states == {
        SelectionCoverageStatus.SELECTED,
        SelectionCoverageStatus.COMPLETED_EMPTY,
        SelectionCoverageStatus.MISSING_EXTRACTION,
        SelectionCoverageStatus.INAPPLICABLE,
    }
    assert result.selection_coverage.has_current_claims is True


def test_unresolved_only_coverage_needs_no_artificial_selection_result():
    expectation = SourceExtractorExpectation(
        10, SOURCE_CODE, 20, 3, ExtractorApplicability.UNRESOLVED, None, None, None
    )
    coverage, selections = _coverage_and_selections((expectation,), {})
    result = AssessmentAggregationInput(1, 2, (), selections, coverage)
    assert result.product_results == ()
    assert result.claim_selection_results == ()


def test_unresolved_source_can_coexist_with_selection_for_another_applicable_source():
    selected = _selected_claim()
    expectations = (
        SourceExtractorExpectation(
            10, SOURCE_CODE, 20, 3, ExtractorApplicability.APPLICABLE,
            *EXTRACTOR_A, APPLICABILITY_ROLE,
        ),
        SourceExtractorExpectation(
            30, "unknown_source", 60, 5, ExtractorApplicability.UNRESOLVED,
            None, None, None,
        ),
    )
    coverage, selections = _coverage_and_selections(
        expectations,
        {
            EXTRACTOR_A: {
                10: _source_record(
                    10, 20, 3, status=SelectionStatus.SELECTED,
                    extraction_id=30, claims=(selected,),
                ),
                30: _source_record(30, 60, 5),
            }
        },
    )

    result = AssessmentAggregationInput(
        1, 2, (_product_result(selected, coverage),), selections, coverage
    )

    assert len(result.claim_selection_results) == 1
    assert result.selection_coverage.has_current_claims is True
    assert any(
        entry.expectation.applicability is ExtractorApplicability.UNRESOLVED
        for entry in result.selection_coverage.entries
    )


def test_empty_product_results_are_valid_when_selection_inputs_are_consistent():
    _, _, coverage, selections = _simple_coverage()
    result = AssessmentAggregationInput(1, 2, (), selections, coverage)
    assert result.product_results == ()


@pytest.mark.parametrize(
    ("field", "value"),
    [("vulnerability_id", 0), ("vulnerability_id", -1), ("vulnerability_id", True),
     ("inventory_snapshot_id", 0), ("inventory_snapshot_id", -1), ("inventory_snapshot_id", True)],
)
def test_aggregation_input_rejects_invalid_ids(field, value):
    data = _valid_input()
    with pytest.raises(ValueError, match=field):
        replace(data, **{field: value})


def test_aggregation_input_rejects_another_vulnerability_in_selection():
    data = _valid_input()
    wrong = ClaimSelectionResult(
        2,
        *EXTRACTOR_A,
        (_source_record(10, 20, 3),),
        False,
        False,
    )
    with pytest.raises(ValueError, match="another Vulnerability"):
        replace(data, claim_selection_results=(wrong,))


def test_aggregation_input_rejects_another_snapshot_and_duplicate_component():
    data = _valid_input()
    wrong_snapshot = _product_result(
        data.selection_coverage.selected_claims[0], data.selection_coverage,
        component_id=51, snapshot_id=9,
    )
    with pytest.raises(ValueError, match="another InventorySnapshot"):
        replace(data, product_results=(wrong_snapshot,))
    with pytest.raises(ValueError, match="duplicate ProductEvaluationResult"):
        replace(data, product_results=(data.product_results[0], data.product_results[0]))


def test_product_result_must_carry_exact_authoritative_coverage_and_policy():
    data = _valid_input()
    entry = data.selection_coverage.entries[0]
    changed_expectation = replace(entry.expectation, source_code="other_source")
    changed_entry = replace(entry, expectation=changed_expectation)
    other_coverage = replace(data.selection_coverage, entries=(changed_entry,))
    other_product = _product_result(data.selection_coverage.selected_claims[0], other_coverage)
    with pytest.raises(ValueError, match="policy version does not match|differs from the authoritative"):
        replace(data, product_results=(other_product,))

    other_policy_coverage = replace(
        data.selection_coverage,
        assessment_policy_version="policy-v2",
    )
    other_policy_product = _product_result(
        data.selection_coverage.selected_claims[0], other_policy_coverage
    )
    with pytest.raises(ValueError, match="policy version"):
        replace(data, product_results=(other_policy_product,))


def test_each_product_result_must_include_every_current_claim_exactly_once():
    data = _valid_input()
    product = data.product_results[0]
    with pytest.raises(ValueError, match="exactly cover selected Claims"):
        replace(data, product_results=(replace(product, claim_dispositions=()),))


def test_product_result_cannot_include_an_extra_claim():
    data = _valid_input()
    selected = data.selection_coverage.selected_claims[0]
    extra_selected = _selected_claim(
        202, source_record_id=11, revision_id=21, extraction_id=31
    )
    extra_coverage, _ = _simple_coverage_for_claim(extra_selected)
    extra_product = _product_result(extra_selected, extra_coverage)
    extra_disposition = extra_product.claim_dispositions[0]
    product = replace(
        data.product_results[0],
        claim_dispositions=tuple(
            sorted(
                data.product_results[0].claim_dispositions + (extra_disposition,),
                key=lambda item: item.claim_id,
            )
        ),
    )
    assert selected.claim_id != extra_selected.claim_id
    with pytest.raises(ValueError, match="exactly cover selected Claims"):
        replace(data, product_results=(product,))


def test_disposition_cannot_substitute_claim_with_same_id_but_different_content():
    data = _valid_input()
    selected = data.selection_coverage.selected_claims[0]
    substituted = _selected_claim(
        selected.claim_id,
        source_record_id=selected.source_record_id,
        revision_id=selected.source_record_revision_id,
        extraction_id=selected.extraction_id,
        locator=selected.claim.source_locator,
        product="substituted-product",
    )
    product = _product_result(selected, data.selection_coverage, disposition_claim=substituted)
    with pytest.raises(ValueError, match="exact selected Claim provenance"):
        replace(data, product_results=(product,))


def test_disposition_cannot_substitute_claim_source_locator():
    data = _valid_input()
    selected = data.selection_coverage.selected_claims[0]
    substituted = _selected_claim(
        selected.claim_id,
        source_record_id=selected.source_record_id,
        revision_id=selected.source_record_revision_id,
        extraction_id=selected.extraction_id,
        locator="/different/locator",
    )
    product = _product_result(selected, data.selection_coverage, disposition_claim=substituted)
    with pytest.raises(ValueError, match="exact selected Claim provenance"):
        replace(data, product_results=(product,))


def test_disposition_component_snapshot_must_match_product_result_component():
    data = _valid_input()
    product = data.product_results[0]
    disposition = product.claim_dispositions[0]
    different_component = InventoryComponentRef(50, "nginx", False, 9)
    invalid_applicability = replace(
        disposition.evaluation.applicability,
        component=different_component,
    )
    invalid_evaluation = replace(
        disposition.evaluation,
        applicability=invalid_applicability,
    )
    invalid_disposition = replace(disposition, evaluation=invalid_evaluation)
    invalid_product = replace(product, claim_dispositions=(invalid_disposition,))
    with pytest.raises(ValueError, match="another Inventory component or Snapshot"):
        replace(data, product_results=(invalid_product,))


def test_disposition_semantic_role_must_match_coverage_expectation():
    data = _valid_input()
    product = _product_result(
        data.selection_coverage.selected_claims[0],
        data.selection_coverage,
        semantic_role=ClaimSemanticRole.CONTEXTUAL_EVIDENCE,
    )
    with pytest.raises(ValueError, match="semantic role"):
        replace(data, product_results=(product,))


def test_selection_result_pairs_must_be_complete_unique_and_expected():
    data = _valid_input()
    selection = data.claim_selection_results[0]
    with pytest.raises(ValueError, match="exactly match applicable expectations"):
        replace(data, claim_selection_results=())
    with pytest.raises(ValueError, match="duplicate ClaimSelectionResult"):
        replace(data, claim_selection_results=(selection, selection))

    extra = replace(selection, extractor_code="extra")
    with pytest.raises(ValueError, match="exactly match applicable expectations"):
        replace(data, claim_selection_results=(selection, extra))


def test_selection_results_reject_missing_or_orphan_source_records():
    data = _valid_input()
    selection = data.claim_selection_results[0]
    with pytest.raises(ValueError, match="missing or orphan"):
        replace(data, claim_selection_results=(replace(selection, source_records=(), has_current_claims=False),))

    extra = _source_record(99, 199, 1)
    with pytest.raises(ValueError, match="missing or orphan"):
        replace(data, claim_selection_results=(replace(selection, source_records=selection.source_records + (extra,), selection_complete=False),))


@pytest.mark.parametrize("revision_field", ["latest_revision_id", "latest_revision_number"])
def test_selection_result_latest_revision_must_match_coverage(revision_field):
    data = _valid_input()
    selection = data.claim_selection_results[0]
    row = selection.source_records[0]
    invalid_row = _source_record(
        row.source_record_id,
        row.latest_revision_id + 1 if revision_field == "latest_revision_id" else row.latest_revision_id,
        row.latest_revision_number + 1 if revision_field == "latest_revision_number" else row.latest_revision_number,
    )
    invalid_selection = replace(selection, source_records=(invalid_row,), selection_complete=False, has_current_claims=False)
    with pytest.raises(ValueError, match="latest Revision"):
        replace(data, claim_selection_results=(invalid_selection,))


def test_selection_result_extraction_status_and_claims_must_rebuild_exact_coverage():
    data = _valid_input()
    selection = data.claim_selection_results[0]
    row = selection.source_records[0]
    completed_empty = _source_record(
        row.source_record_id,
        row.latest_revision_id,
        row.latest_revision_number,
        status=SelectionStatus.COMPLETED_EMPTY,
        extraction_id=row.selected_extraction_id,
    )
    invalid = replace(selection, source_records=(completed_empty,), has_current_claims=False)
    with pytest.raises(ValueError, match="does not match ClaimSelectionResult"):
        replace(data, claim_selection_results=(invalid,))


def test_selection_result_extraction_id_must_match_selected_coverage():
    data = _valid_input()
    selection = data.claim_selection_results[0]
    row = _source_record(
        10, 20, 3, status=SelectionStatus.COMPLETED_EMPTY, extraction_id=999
    )
    invalid = replace(selection, source_records=(row,), has_current_claims=False)
    with pytest.raises(ValueError, match="does not match ClaimSelectionResult"):
        replace(data, claim_selection_results=(invalid,))


def test_coverage_with_duplicate_claim_ids_is_rejected():
    selected = _selected_claim()
    second_expectation = SourceExtractorExpectation(
        11, "source-b", 21, 1, ExtractorApplicability.APPLICABLE,
        *EXTRACTOR_A, APPLICABILITY_ROLE,
    )
    duplicate_selection = replace(selected, source_record_id=11, source_record_revision_id=21)
    rows = (
        _source_record(10, 20, 3, status=SelectionStatus.SELECTED, extraction_id=30, claims=(selected,)),
        _source_record(11, 21, 1, status=SelectionStatus.SELECTED, extraction_id=30, claims=(duplicate_selection,)),
    )
    selection = ClaimSelectionResult(1, *EXTRACTOR_A, rows, True, True)
    expectation_a = SourceExtractorExpectation(
        10, SOURCE_CODE, 20, 3, ExtractorApplicability.APPLICABLE,
        *EXTRACTOR_A, APPLICABILITY_ROLE,
    )
    coverage = build_selection_coverage(
        vulnerability_id=1,
        assessment_policy_version="policy-v1",
        expectations=(expectation_a, second_expectation),
        selection_results=(selection,),
    )
    with pytest.raises(ValueError, match="duplicate selected Claim IDs"):
        AssessmentAggregationInput(1, 2, (), (selection,), coverage)


def test_assessment_evaluation_result_is_typed_immutable_and_canonical():
    data = _valid_input()
    result = AssessmentEvaluationResult(
        vulnerability_id=data.vulnerability_id,
        inventory_snapshot_id=data.inventory_snapshot_id,
        status=AssessmentStatus.AFFECTED,
        product_results=data.product_results,
        claim_selection_results=data.claim_selection_results,
        selection_coverage=data.selection_coverage,
        reason_codes=("z_reason", "a_reason", "z_reason"),
        summary="Affected by a current Claim.",
        explanation="The product result supports affected.",
    )
    assert result.reason_codes == ("a_reason", "z_reason")
    assert result.product_results == data.product_results
    assert result.selection_coverage is data.selection_coverage
    with pytest.raises((AttributeError, TypeError)):
        result.status = AssessmentStatus.UNKNOWN


def test_assessment_evaluation_result_rejects_invalid_status_and_empty_text():
    data = _valid_input()
    common = dict(
        vulnerability_id=1,
        inventory_snapshot_id=2,
        product_results=data.product_results,
        claim_selection_results=data.claim_selection_results,
        selection_coverage=data.selection_coverage,
        reason_codes=(),
        summary="summary",
        explanation="explanation",
    )
    with pytest.raises(TypeError, match="AssessmentStatus"):
        AssessmentEvaluationResult(status="affected", **common)
    with pytest.raises(ValueError, match="summary"):
        AssessmentEvaluationResult(status=AssessmentStatus.UNKNOWN, **{**common, "summary": " "})


@pytest.mark.parametrize("reason_codes", ["ab", b"ab"])
def test_assessment_evaluation_result_rejects_scalar_reason_codes(reason_codes):
    data = _valid_input()
    with pytest.raises(TypeError, match="reason_codes"):
        AssessmentEvaluationResult(
            vulnerability_id=data.vulnerability_id,
            inventory_snapshot_id=data.inventory_snapshot_id,
            status=AssessmentStatus.UNKNOWN,
            product_results=data.product_results,
            claim_selection_results=data.claim_selection_results,
            selection_coverage=data.selection_coverage,
            reason_codes=reason_codes,
            summary="Summary.",
            explanation="Explanation.",
        )
