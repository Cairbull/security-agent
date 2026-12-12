from dataclasses import replace
from datetime import datetime, timezone

import pytest

from security_agent.assessment.dto import AssessmentData
from security_agent.assessment.status import AssessmentStatus
from security_agent.events.notification import generate_notification_event
from security_agent.notifications.exceptions import (
    NotificationMessageTooLongError,
    NotificationPayloadError,
)
from security_agent.notifications.payload import (
    PAYLOAD_SCHEMA_VERSION,
    notification_event_from_payload,
    notification_event_to_payload,
    render_notification_payload,
)


FINGERPRINT = "a" * 64
EVALUATED_AT = datetime(2026, 2, 3, 4, 5, 6, 123456, tzinfo=timezone.utc)


def _event(**changes):
    values = {
        "vulnerability_id": 10,
        "inventory_snapshot_id": 20,
        "status": AssessmentStatus.AFFECTED.value,
        "summary": "At least one component is affected.",
        "cve_id": "CVE-2026-1234",
        "source": "nvd",
        "inventory_snapshot_at": "2026-01-02T03:04:05.000000Z",
    }
    values.update(changes)
    assessment = AssessmentData(
        vulnerability_id=values["vulnerability_id"],
        inventory_snapshot_id=values["inventory_snapshot_id"],
        status=values["status"],
        policy_version="policy-v1",
        engine_version="engine-v1",
        engine_build_ref=None,
        decision_trace={},
        reason_code="component_affected",
        summary=values["summary"],
        supersedes_assessment_id=None,
        evaluated_at=EVALUATED_AT,
    )
    event = generate_notification_event(
        assessment,
        input_fingerprint=FINGERPRINT,
        cve_id=values["cve_id"],
        source=values["source"],
        inventory_snapshot_at=values["inventory_snapshot_at"],
    )
    assert event is not None
    return event


def _payload(**changes):
    event = _event()
    if changes:
        event = replace(event, **changes)
    return notification_event_to_payload(event)


def test_payload_roundtrip_restores_the_event():
    event = _event()

    restored = notification_event_from_payload(
        notification_event_to_payload(event)
    )

    assert restored == event


def test_payload_records_the_schema_version_and_all_fields():
    payload = _payload()

    assert payload["schema_version"] == PAYLOAD_SCHEMA_VERSION
    assert payload["status"] == "affected"
    assert payload["evaluated_at"] == "2026-02-03T04:05:06.123456Z"
    assert payload["cve_id"] == "CVE-2026-1234"


def test_payload_roundtrip_keeps_missing_optional_values():
    event = _event(cve_id=None, source=None, inventory_snapshot_at=None)

    restored = notification_event_from_payload(
        notification_event_to_payload(event)
    )

    assert restored.cve_id is None
    assert restored.source is None
    assert restored.inventory_snapshot_at is None


def test_payload_accepts_absent_optional_keys():
    payload = _payload()
    for key in ("cve_id", "source", "inventory_snapshot_at"):
        payload.pop(key)

    restored = notification_event_from_payload(payload)

    assert restored.cve_id is None
    assert restored.source is None
    assert restored.inventory_snapshot_at is None


def test_serialization_rejects_a_foreign_object():
    with pytest.raises(NotificationPayloadError):
        notification_event_to_payload({"event_key": "event:1"})


@pytest.mark.parametrize(
    "missing_key",
    [
        "schema_version",
        "event_key",
        "event_type",
        "vulnerability_id",
        "inventory_snapshot_id",
        "status",
        "reason_code",
        "summary",
        "input_fingerprint",
        "evaluated_at",
    ],
)
def test_missing_required_keys_are_rejected(missing_key):
    payload = _payload()
    payload.pop(missing_key)

    with pytest.raises(NotificationPayloadError):
        notification_event_from_payload(payload)


def test_unknown_keys_are_rejected():
    payload = _payload()
    payload["unexpected"] = "value"

    with pytest.raises(NotificationPayloadError):
        notification_event_from_payload(payload)


def test_unsupported_schema_version_is_rejected():
    payload = _payload()
    payload["schema_version"] = 2

    with pytest.raises(NotificationPayloadError):
        notification_event_from_payload(payload)


def test_non_object_payload_is_rejected():
    with pytest.raises(NotificationPayloadError):
        notification_event_from_payload(["not", "an", "object"])


def test_unknown_assessment_status_is_rejected():
    payload = _payload()
    payload["status"] = "archived"

    with pytest.raises(NotificationPayloadError):
        notification_event_from_payload(payload)


def test_invalid_evaluated_at_is_rejected():
    payload = _payload()
    payload["evaluated_at"] = "2026-02-03 04:05:06"

    with pytest.raises(NotificationPayloadError):
        notification_event_from_payload(payload)


def test_non_canonical_optional_timestamp_is_rejected():
    payload = _payload()
    payload["inventory_snapshot_at"] = "2026-01-02T03:04:05Z"

    with pytest.raises(NotificationPayloadError):
        notification_event_from_payload(payload)


def test_non_positive_identifier_is_rejected():
    payload = _payload()
    payload["vulnerability_id"] = 0

    with pytest.raises(NotificationPayloadError):
        notification_event_from_payload(payload)


def test_render_uses_the_existing_plain_text_formatter():
    text = render_notification_payload(_payload())

    assert "Assessment notification" in text
    assert "CVE: CVE-2026-1234" in text
    assert "Assessment status: AFFECTED" in text
    assert "Inventory snapshot: 20" in text


def test_render_rejects_a_message_over_the_transport_limit():
    payload = _payload(summary="x" * 5000)

    with pytest.raises(NotificationMessageTooLongError):
        render_notification_payload(payload)
