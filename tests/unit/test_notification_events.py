from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest

from security_agent.assessment.dto import AssessmentData
from security_agent.assessment.status import AssessmentStatus
from security_agent.events.exceptions import NotificationEventInputError
from security_agent.events.notification import (
    EVENT_KEY_VERSION,
    EVENT_TYPE,
    NotificationEvent,
    build_event_key,
    generate_notification_event,
)
from security_agent.events.notification_identity import notification_content_digest


FINGERPRINT = "a" * 64
NOW = datetime(2026, 2, 3, 4, 5, 6, 123456, tzinfo=timezone.utc)
SNAPSHOT_AT = "2026-01-02T03:04:05.000000Z"


def _assessment(**changes):
    values = {
        "vulnerability_id": 10,
        "inventory_snapshot_id": 20,
        "status": AssessmentStatus.AFFECTED.value,
        "policy_version": "policy-v1",
        "engine_version": "engine-v1",
        "engine_build_ref": None,
        "decision_trace": {"rules": []},
        "reason_code": "component_affected",
        "summary": "At least one component is affected.",
        "supersedes_assessment_id": None,
        "evaluated_at": NOW,
    }
    values.update(changes)
    return AssessmentData(**values)


def _event(**changes):
    values = {
        "assessment": _assessment(),
        "input_fingerprint": FINGERPRINT,
    }
    values.update(changes)
    event = generate_notification_event(**values)
    assert event is not None
    return event


def test_event_key_is_stable_for_identical_assessment_inputs():
    first = _event()
    second = _event()
    assert first == second
    assert first.event_key == second.event_key
    expected_digest = notification_content_digest(
        event_type=EVENT_TYPE,
        vulnerability_id=10,
        inventory_snapshot_id=20,
        status=AssessmentStatus.AFFECTED.value,
        reason_code="component_affected",
        summary="At least one component is affected.",
        input_fingerprint=FINGERPRINT,
        cve_id=None,
        source=None,
        inventory_snapshot_at=None,
    )
    assert first.event_key == "assessment-notification:v2:10:20:{}".format(
        expected_digest
    )


def test_event_key_changes_with_status_snapshot_vulnerability_and_fingerprint():
    baseline = _event().event_key
    assert _event(
        assessment=_assessment(status=AssessmentStatus.NEEDS_REVIEW.value)
    ).event_key != baseline
    assert _event(
        assessment=_assessment(inventory_snapshot_id=21)
    ).event_key != baseline
    assert _event(assessment=_assessment(vulnerability_id=11)).event_key != baseline
    assert _event(input_fingerprint="b" * 64).event_key != baseline


def test_no_event_for_non_notifiable_statuses():
    for status in (AssessmentStatus.NOT_AFFECTED, AssessmentStatus.UNKNOWN):
        assert (
            generate_notification_event(
                _assessment(status=status.value),
                input_fingerprint=FINGERPRINT,
            )
            is None
        )


def test_event_payload_contains_assessment_and_optional_context():
    event = _event(cve_id="CVE-2026-1234", source="nvd", inventory_snapshot_at=SNAPSHOT_AT)
    assert event.event_type == EVENT_TYPE
    assert event.vulnerability_id == 10
    assert event.inventory_snapshot_id == 20
    assert event.status is AssessmentStatus.AFFECTED
    assert event.reason_code == "component_affected"
    assert event.summary == "At least one component is affected."
    assert event.input_fingerprint == FINGERPRINT
    assert event.evaluated_at == NOW
    assert event.cve_id == "CVE-2026-1234"
    assert event.source == "nvd"
    assert event.inventory_snapshot_at == SNAPSHOT_AT


def test_event_keeps_missing_optional_context_explicit():
    event = _event()
    assert event.cve_id is None
    assert event.source is None
    assert event.inventory_snapshot_at is None


def test_event_normalizes_evaluated_at_to_utc():
    shifted = NOW.astimezone(timezone(timedelta(hours=2)))
    event = _event(assessment=_assessment(evaluated_at=shifted))
    assert event.evaluated_at == NOW
    assert event.evaluated_at.tzinfo == timezone.utc


@pytest.mark.parametrize(
    "fingerprint",
    ["a" * 63, "a" * 65, "A" * 64, "g" * 64, ""],
)
def test_event_rejects_invalid_fingerprint(fingerprint):
    with pytest.raises(NotificationEventInputError, match="input_fingerprint"):
        _event(input_fingerprint=fingerprint)


def test_event_rejects_non_assessment_data():
    with pytest.raises(NotificationEventInputError, match="AssessmentData"):
        generate_notification_event(object(), input_fingerprint=FINGERPRINT)


def test_event_rejects_invalid_optional_snapshot_time():
    with pytest.raises(NotificationEventInputError, match="inventory_snapshot_at"):
        _event(inventory_snapshot_at="2026-01-02T03:04:05Z")


def test_event_rejects_direct_construction_for_other_statuses():
    with pytest.raises(NotificationEventInputError, match="affected or needs_review"):
        NotificationEvent(
            event_key="key",
            event_type=EVENT_TYPE,
            vulnerability_id=10,
            inventory_snapshot_id=20,
            status=AssessmentStatus.UNKNOWN,
            reason_code="unknown",
            summary="Unknown.",
            input_fingerprint=FINGERPRINT,
            evaluated_at=NOW,
        )


def test_build_event_key_validates_status_type():
    with pytest.raises(NotificationEventInputError, match="AssessmentStatus"):
        build_event_key(
            vulnerability_id=10,
            inventory_snapshot_id=20,
            status="affected",
            input_fingerprint=FINGERPRINT,
        )


def test_event_is_immutable():
    event = _event()
    with pytest.raises(FrozenInstanceError):
        event.event_key = "other"
