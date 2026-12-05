from datetime import datetime, timezone

import pytest

from security_agent.assessment.dto import (
    AssessmentData,
    InventoryComponentInputDraft,
    InventoryComponentSlotInputDraft,
)
from security_agent.assessment.exceptions import AssessmentHashError
from security_agent.assessment.fingerprint import AssessmentFingerprintService, HashedInput


def _assessment(**changes):
    values = {
        "vulnerability_id": 10,
        "inventory_snapshot_id": 20,
        "status": "unknown",
        "policy_version": "p1",
        "engine_version": "e1",
        "engine_build_ref": None,
        "decision_trace": {"trace": "ignored"},
        "reason_code": "unknown_data",
        "summary": "No sufficient data.",
        "supersedes_assessment_id": None,
        "evaluated_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }
    values.update(changes)
    return AssessmentData(**values)


def test_fingerprint_is_order_independent_and_retains_duplicate_inputs():
    service = AssessmentFingerprintService()
    component = InventoryComponentInputDraft("one", "selected", 5)
    slot = InventoryComponentSlotInputDraft("two", "missing", "nginx", {"absent": True})
    entries = [HashedInput(component, "a" * 64), HashedInput(slot, "b" * 64)]
    expected = service.compute(_assessment(), entries)
    assert service.compute(_assessment(), list(reversed(entries))) == expected
    assert service.compute(_assessment(), entries + [entries[0]]) != expected


def test_fingerprint_tracks_hash_reason_and_descriptor():
    service = AssessmentFingerprintService()
    item = InventoryComponentInputDraft("x", "selected", 5)
    baseline = service.compute(_assessment(), [HashedInput(item, "a" * 64)])
    assert service.compute(
        _assessment(), [HashedInput(item, "b" * 64)]
    ) != baseline
    revised = InventoryComponentInputDraft("other-local-key", "rejected by policy", 5)
    assert service.compute(_assessment(), [HashedInput(revised, "a" * 64)]) != baseline
    slot1 = InventoryComponentSlotInputDraft("s1", "missing", "nginx", {"absent": True})
    slot2 = InventoryComponentSlotInputDraft("s2", "missing", "nginx", {"absent": False})
    assert service.compute(_assessment(), [HashedInput(slot1, "c" * 64)]) != service.compute(
        _assessment(), [HashedInput(slot2, "c" * 64)]
    )


def test_fingerprint_tracks_assessment_policy_version():
    service = AssessmentFingerprintService()
    item = InventoryComponentInputDraft("component", "selected", 5)
    hashed = [HashedInput(item, "a" * 64)]
    baseline = service.compute(_assessment(policy_version="policy-v1"), hashed)
    assert service.compute(_assessment(policy_version="policy-v1"), hashed) == baseline
    assert service.compute(_assessment(policy_version="policy-v2"), hashed) != baseline


def test_fingerprint_ignores_result_metadata_and_local_input_key():
    service = AssessmentFingerprintService()
    first_item = InventoryComponentInputDraft("local-one", "selected", 5)
    second_item = InventoryComponentInputDraft("local-two", "selected", 5)
    first = service.compute(_assessment(), [HashedInput(first_item, "a" * 64)])
    second = service.compute(
        _assessment(
            status="affected",
            decision_trace={"other": [1, 2]},
            summary="Different output",
            reason_code="different_result",
            evaluated_at=datetime(2027, 1, 1, tzinfo=timezone.utc),
        ),
        [HashedInput(second_item, "a" * 64)],
    )
    assert first == second


def test_fingerprint_rejects_bad_content_hash():
    with pytest.raises(AssessmentHashError):
        AssessmentFingerprintService().compute(
            _assessment(), [HashedInput(InventoryComponentInputDraft("x", "selected", 1), "ABC")]
        )
