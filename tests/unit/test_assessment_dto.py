from dataclasses import FrozenInstanceError

import pytest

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
from security_agent.assessment.exceptions import AssessmentInputValidationError


def _assessment():
    from datetime import datetime, timezone

    return AssessmentData(
        vulnerability_id=1,
        inventory_snapshot_id=2,
        status="unknown",
        policy_version="policy-1",
        engine_version="engine-1",
        engine_build_ref=None,
        decision_trace={"nodes": [{"decision": "unknown"}]},
        reason_code="insufficient_data",
        summary="Insufficient evidence.",
        supersedes_assessment_id=None,
        evaluated_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def test_all_six_input_dtos_expose_typed_references():
    drafts = (
        InventoryComponentInputDraft("component", "selected", 11),
        InventoryComponentSlotInputDraft("slot", "missing", "nginx", {"state": "absent"}),
        SourceRecordRevisionInputDraft("revision", "source evidence", 21, 31),
        VulnerabilitySourceRecordInputDraft("correlation", "correlation", 21, 31),
        AffectedProductExtractionInputDraft("extraction", "extractor result", 21, 41, 31),
        AffectedProductClaimInputDraft("claim", "claim evidence", 51, 21, 41, 31),
    )
    assert [draft.input_type for draft in drafts] == [
        "inventory_component",
        "inventory_component_slot",
        "source_record_revision",
        "vulnerability_source_record",
        "affected_product_extraction",
        "affected_product_claim",
    ]
    assert drafts[-1].references() == {
        "inventory_component_id": None,
        "affected_product_claim_id": 51,
        "source_record_revision_id": 21,
        "affected_product_extraction_id": 41,
        "vulnerability_source_record_id": 31,
    }


@pytest.mark.parametrize(
    "factory",
    [
        lambda: InventoryComponentInputDraft("x", "selected", 0),
        lambda: SourceRecordRevisionInputDraft("x", "selected", 0, 1),
        lambda: AffectedProductClaimInputDraft("x", "selected", -1, 1, 2, 3),
        lambda: InventoryComponentSlotInputDraft("x", "selected", "package", {}),
        lambda: InventoryComponentSlotInputDraft("x", "selected", "nginx", None),
    ],
)
def test_input_dtos_reject_invalid_typed_fields(factory):
    with pytest.raises(AssessmentInputValidationError):
        factory()


def test_assessment_draft_validates_input_keys_and_evidence_references():
    item = InventoryComponentInputDraft("os", "selected", 4)
    evidence = AssessmentEvidenceDraft(
        input_key="os",
        evidence_type="inventory_state",
        polarity="insufficient",
        explanation="Version is unknown.",
    )
    assert AssessmentDraft(_assessment(), [item], [evidence]).inputs == (item,)
    with pytest.raises(AssessmentInputValidationError, match="unique"):
        AssessmentDraft(
            _assessment(),
            [item, InventoryComponentInputDraft("os", "another", 5)],
            [evidence],
        )
    with pytest.raises(AssessmentInputValidationError, match="unknown input_key"):
        AssessmentDraft(
            _assessment(),
            [item],
            [AssessmentEvidenceDraft("missing", "source_revision", "neutral", "No source")],
        )
    with pytest.raises(AssessmentInputValidationError, match="at least one Evidence"):
        AssessmentDraft(_assessment(), [item], [])
    with pytest.raises(AssessmentInputValidationError, match="supported input"):
        AssessmentDraft(_assessment(), [], [evidence])


def test_dto_json_is_deeply_immutable_and_detached_from_inputs():
    original = {"nested": {"items": ["one", {"value": 2}]}}
    slot = InventoryComponentSlotInputDraft("slot", "not present", "nginx", original)
    original["nested"]["items"][1]["value"] = 9
    original["nested"]["items"].append("late")
    assert slot.descriptor_json["nested"]["items"][1]["value"] == 2
    assert len(slot.descriptor_json["nested"]["items"]) == 2
    with pytest.raises(TypeError):
        slot.descriptor_json["nested"]["other"] = True
    with pytest.raises(TypeError):
        slot.descriptor_json["nested"]["items"][1]["value"] = 3
    with pytest.raises(AttributeError):
        slot.descriptor_json["nested"]["items"].append("blocked")

    trace_source = {"steps": [{"value": "before"}]}
    assessment = _assessment()
    trace = AssessmentData(
        **{
            **assessment.__dict__,
            "decision_trace": trace_source,
        }
    )
    trace_source["steps"][0]["value"] = "after"
    assert trace.decision_trace["steps"][0]["value"] == "before"
    with pytest.raises(FrozenInstanceError):
        trace.status = "affected"


def test_dto_rejects_invalid_status_naive_time_and_json_cycles():
    from datetime import datetime

    with pytest.raises(AssessmentInputValidationError):
        AssessmentData(
            vulnerability_id=1,
            inventory_snapshot_id=2,
            status="invalid",
            policy_version="p",
            engine_version="e",
            engine_build_ref=None,
            decision_trace={},
            reason_code="r",
            summary="s",
            supersedes_assessment_id=None,
            evaluated_at=datetime(2026, 1, 1),
        )
    cyclical = []
    cyclical.append(cyclical)
    with pytest.raises(AssessmentInputValidationError, match="cycles"):
        InventoryComponentSlotInputDraft("slot", "reason", "nginx", cyclical)
