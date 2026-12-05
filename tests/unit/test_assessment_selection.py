from dataclasses import FrozenInstanceError

import pytest

from security_agent.assessment.selection import (
    ClaimSelectionResult,
    SelectedClaim,
    SelectionReason,
    SelectionStatus,
    SourceRecordSelectionResult,
)
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)


def _claim(locator="/a", context=None):
    return AffectedProductClaimDraft(
        vendor="vendor",
        product="product",
        vulnerable=True,
        cpe_2_3=None,
        ecosystem=None,
        package_identifier=None,
        version_scheme=None,
        version_expression="1.x",
        lower_version=None,
        lower_inclusive=None,
        upper_version=None,
        upper_inclusive=None,
        fixed_versions=["2.0"],
        parser_status=ClaimParserStatus.PARSED,
        source_locator=locator,
        configuration_context=context,
    )


def _selected_claim(claim_id, locator="/a", context=None):
    return SelectedClaim(claim_id, 10, 20, 30, 40, _claim(locator, context))


def _claim_for_record(record_id, claim_id, locator="/a", context=None):
    return SelectedClaim(
        claim_id,
        10,
        record_id,
        100 + record_id,
        200 + record_id,
        _claim(locator, context),
    )


def _record(record_id, claims=(), *, status=SelectionStatus.SELECTED):
    if status is SelectionStatus.MISSING_EXTRACTION:
        return SourceRecordSelectionResult(
            source_record_id=record_id,
            latest_revision_id=100 + record_id,
            latest_revision_number=1,
            selected_extraction_id=None,
            selection_status=status,
            selection_reason=SelectionReason.EXTRACTION_MISSING,
            selected_claims=(),
            selection_complete=False,
            has_current_claims=False,
        )
    if status is SelectionStatus.COMPLETED_EMPTY:
        return SourceRecordSelectionResult(
            source_record_id=record_id,
            latest_revision_id=100 + record_id,
            latest_revision_number=1,
            selected_extraction_id=200 + record_id,
            selection_status=status,
            selection_reason=SelectionReason.EXTRACTION_COMPLETED_EMPTY,
            selected_claims=(),
            selection_complete=True,
            has_current_claims=False,
        )
    return SourceRecordSelectionResult(
        source_record_id=record_id,
        latest_revision_id=100 + record_id,
        latest_revision_number=1,
        selected_extraction_id=200 + record_id,
        selection_status=status,
        selection_reason=SelectionReason.EXTRACTION_SELECTED,
        selected_claims=claims,
        selection_complete=True,
        has_current_claims=bool(claims),
    )


def test_source_record_result_sorts_claims_and_enforces_completed_empty_semantics():
    record = _record(2, (_claim_for_record(2, 3, "/z"), _claim_for_record(2, 2, "/a")))
    assert [item.claim.source_locator for item in record.selected_claims] == ["/a", "/z"]
    empty = _record(3, status=SelectionStatus.COMPLETED_EMPTY)
    assert empty.selection_complete is True
    assert empty.has_current_claims is False
    assert empty.selected_claims == ()


def test_claim_selection_result_is_deterministic_and_derives_global_flags():
    selected = _record(2, (_claim_for_record(2, 4),))
    missing = _record(1, status=SelectionStatus.MISSING_EXTRACTION)
    first = ClaimSelectionResult(10, "extractor", "1", (selected, missing), False, True)
    second = ClaimSelectionResult(10, "extractor", "1", (missing, selected), False, True)
    assert first == second
    assert [item.source_record_id for item in first.source_records] == [1, 2]
    assert first.selected_claims == (selected.selected_claims[0],)


def test_selection_dtos_are_frozen_and_nested_json_is_deeply_immutable():
    original = {"configuration": {"nodes": [{"operator": "OR"}]}}
    selected = _claim_for_record(1, 1, context=original)
    result = ClaimSelectionResult(
        10,
        "extractor",
        "1",
        (_record(1, (selected,)),),
        True,
        True,
    )
    original["configuration"]["nodes"].append({"operator": "AND"})
    context = result.selected_claims[0].claim.configuration_context
    assert len(context["configuration"]["nodes"]) == 1
    with pytest.raises(TypeError):
        context["configuration"]["other"] = True
    with pytest.raises(TypeError):
        context["configuration"]["nodes"][0]["operator"] = "AND"
    with pytest.raises(AttributeError):
        context["configuration"]["nodes"].append({})
    with pytest.raises(FrozenInstanceError):
        result.has_current_claims = False
    with pytest.raises(FrozenInstanceError):
        selected.claim_id = 9
    assert result.selected_claims[0].claim.fixed_versions == ("2.0",)


@pytest.mark.parametrize(
    "factory",
    [
        lambda: SelectedClaim(0, 1, 1, 1, 1, _claim()),
        lambda: SelectedClaim(1, 1, 1, 1, 1, object()),
        lambda: SourceRecordSelectionResult(
            1,
            1,
            1,
            None,
            SelectionStatus.MISSING_EXTRACTION,
            SelectionReason.EXTRACTION_MISSING,
            (),
            True,
            False,
        ),
        lambda: SourceRecordSelectionResult(
            1, 1, 1, None, SelectionStatus.SELECTED,
            SelectionReason.EXTRACTION_SELECTED, (), True, False
        ),
        lambda: ClaimSelectionResult(1, "x", "1", (), False, False),
        lambda: ClaimSelectionResult(1, "x", "1", (_record(1), _record(1)), True, False),
    ],
)
def test_selection_dtos_reject_invalid_or_inconsistent_values(factory):
    with pytest.raises((TypeError, ValueError, AttributeError)):
        factory()


def test_selection_dtos_reject_claims_outside_selected_scope():
    claim = _claim_for_record(1, 1)
    with pytest.raises(ValueError, match="belong to this record"):
        SourceRecordSelectionResult(
            2,
            30,
            1,
            40,
            SelectionStatus.SELECTED,
            SelectionReason.EXTRACTION_SELECTED,
            (claim,),
            True,
            True,
        )
    with pytest.raises(ValueError, match="selected Vulnerability"):
        mismatched_vulnerability_claim = SelectedClaim(
            1, 11, 2, 102, 202, _claim()
        )
        ClaimSelectionResult(
            10,
            "extractor",
            "1",
            (_record(2, (mismatched_vulnerability_claim,)),),
            True,
            True,
        )


def test_invalid_selection_result_types_are_rejected():
    with pytest.raises(ValueError):
        ClaimSelectionResult(1, " ", "1", (), True, False)
    with pytest.raises(TypeError):
        ClaimSelectionResult(1, "x", "1", (object(),), True, False)
