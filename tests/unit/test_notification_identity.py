"""Unit tests for the v2 notification identity (Outbox event keys)."""

import pytest

from security_agent.events.exceptions import NotificationIdentityError
from security_agent.events.notification_identity import (
    EVENT_KEY_PREFIX,
    EVENT_KEY_VERSION_V2,
    NOTIFICATION_IDENTITY_SCHEME,
    build_event_key_v2,
    notification_content_digest,
    notification_content_digest_from_payload,
    notification_identity_fields,
)


FINGERPRINT = "a" * 64
OTHER_FINGERPRINT = "b" * 64
SNAPSHOT_AT = "2026-01-02T03:04:05.000000Z"

BASE_FIELDS = dict(
    event_type="INFRASTRUCTURE_AFFECTED",
    vulnerability_id=10,
    inventory_snapshot_id=20,
    status="affected",
    reason_code="component_affected",
    summary="At least one component is affected.",
    input_fingerprint=FINGERPRINT,
    cve_id="CVE-2026-1234",
    source="ubuntu_oval_cve_resolute",
    inventory_snapshot_at=SNAPSHOT_AT,
)


def _digest(**changes):
    fields = dict(BASE_FIELDS)
    fields.update(changes)
    return notification_content_digest(**fields)


def _payload(**changes):
    payload = {
        "schema_version": 1,
        "event_key": "assessment-notification:v1:10:20:affected:" + FINGERPRINT,
        "event_type": "INFRASTRUCTURE_AFFECTED",
        "vulnerability_id": 10,
        "inventory_snapshot_id": 20,
        "status": "affected",
        "reason_code": "component_affected",
        "summary": "At least one component is affected.",
        "input_fingerprint": FINGERPRINT,
        "evaluated_at": "2026-02-03T04:05:06.123456Z",
        "cve_id": "CVE-2026-1234",
        "source": "ubuntu_oval_cve_resolute",
        "inventory_snapshot_at": SNAPSHOT_AT,
    }
    payload.update(changes)
    return payload


def test_digest_is_deterministic():
    assert _digest() == _digest()
    assert _digest() == notification_content_digest(**BASE_FIELDS)


def test_identity_fields_use_the_scheme_and_explicit_nulls():
    fields = notification_identity_fields(**BASE_FIELDS)
    assert fields["scheme"] == NOTIFICATION_IDENTITY_SCHEME
    absent = notification_identity_fields(
        event_type="INFRASTRUCTURE_AFFECTED",
        vulnerability_id=10,
        inventory_snapshot_id=20,
        status="affected",
        reason_code="component_affected",
        summary="summary",
        input_fingerprint=FINGERPRINT,
    )
    assert absent["cve_id"] is None
    assert absent["source"] is None
    assert absent["inventory_snapshot_at"] is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("event_type", "VULNERABILITY_UPDATED"),
        ("vulnerability_id", 11),
        ("inventory_snapshot_id", 21),
        ("status", "needs_review"),
        ("reason_code", "component_needs_review"),
        ("summary", "Different summary."),
        ("input_fingerprint", OTHER_FINGERPRINT),
        ("cve_id", "CVE-2026-9999"),
        ("source", "nvd"),
        ("inventory_snapshot_at", "2026-02-02T03:04:05.000000Z"),
    ],
)
def test_digest_changes_with_every_identity_field(field, value):
    assert _digest(**{field: value}) != _digest()


@pytest.mark.parametrize(
    "field,value",
    [
        ("cve_id", None),
        ("source", None),
        ("inventory_snapshot_at", None),
    ],
)
def test_absence_of_an_optional_field_changes_the_digest(field, value):
    assert _digest(**{field: value}) != _digest()


def test_payload_digest_ignores_excluded_fields():
    baseline = notification_content_digest_from_payload(_payload())
    # evaluated_at, event_key and schema_version are excluded from identity.
    assert (
        notification_content_digest_from_payload(
            _payload(
                evaluated_at="2027-01-01T00:00:00.000000Z",
                event_key="assessment-notification:v2:10:20:" + FINGERPRINT,
                schema_version=1,
            )
        )
        == baseline
    )


def test_payload_digest_matches_field_digest_for_equivalent_payloads():
    assert (
        notification_content_digest_from_payload(_payload())
        == _digest()
    )


def test_payload_digest_changes_with_identity_fields():
    baseline = notification_content_digest_from_payload(_payload())
    assert (
        notification_content_digest_from_payload(_payload(reason_code="other"))
        != baseline
    )
    assert (
        notification_content_digest_from_payload(_payload(cve_id=None))
        != baseline
    )


def _payload_missing(field):
    payload = _payload()
    del payload[field]
    return payload


@pytest.mark.parametrize(
    "payload",
    [
        None,
        "text",
        [],
        {},
        {"event_type": "INFRASTRUCTURE_AFFECTED"},
        _payload_missing("summary"),
        _payload_missing("input_fingerprint"),
    ],
)
def test_payload_without_establishable_identity_raises(payload):
    with pytest.raises(NotificationIdentityError):
        notification_content_digest_from_payload(payload)


def test_v2_key_format_and_length():
    key = build_event_key_v2(
        vulnerability_id=10,
        inventory_snapshot_id=20,
        content_digest=FINGERPRINT,
    )
    assert key == "assessment-notification:v2:10:20:" + FINGERPRINT
    assert key.startswith(EVENT_KEY_PREFIX + ":" + EVENT_KEY_VERSION_V2 + ":")
    assert len(key) <= 256
    # A large vulnerability/snapshot id stays within the column limit.
    large = build_event_key_v2(
        vulnerability_id=2**31 - 1,
        inventory_snapshot_id=2**31 - 1,
        content_digest="f" * 64,
    )
    assert len(large) <= 256


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(vulnerability_id=0, inventory_snapshot_id=20, content_digest=FINGERPRINT),
        dict(vulnerability_id=-1, inventory_snapshot_id=20, content_digest=FINGERPRINT),
        dict(vulnerability_id=10, inventory_snapshot_id=0, content_digest=FINGERPRINT),
        dict(vulnerability_id=10, inventory_snapshot_id=20, content_digest="A" * 64),
        dict(vulnerability_id=10, inventory_snapshot_id=20, content_digest="a" * 63),
        dict(vulnerability_id=10, inventory_snapshot_id=20, content_digest=""),
    ],
)
def test_v2_key_rejects_invalid_inputs(kwargs):
    with pytest.raises(NotificationIdentityError):
        build_event_key_v2(**kwargs)


@pytest.mark.parametrize(
    "field,value",
    [
        ("event_type", ""),
        ("vulnerability_id", "10"),
        ("status", None),
        ("reason_code", " "),
        ("summary", ""),
        ("input_fingerprint", "A" * 64),
        ("cve_id", 5),
    ],
)
def test_identity_fields_fail_closed(field, value):
    fields = dict(BASE_FIELDS)
    fields[field] = value
    with pytest.raises(NotificationIdentityError):
        notification_content_digest(**fields)


def test_notification_content_digest_rejects_unknown_fields():
    with pytest.raises(NotificationIdentityError):
        notification_content_digest(**BASE_FIELDS, evaluated_at="x")


__all__ = []