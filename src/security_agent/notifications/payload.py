"""Canonical JSON payload for a stored ``NotificationEvent``.

The Outbox stores the event as JSON. This module is the single translation
between that stored payload and the immutable event consumed by the formatter.
Schema version 1 is strict: missing required keys and unknown keys are rejected
so a damaged payload fails visibly instead of being delivered incorrectly.
"""

from datetime import datetime, timezone
from typing import Any

from security_agent.assessment.status import AssessmentStatus
from security_agent.events.exceptions import NotificationEventError
from security_agent.events.notification import NotificationEvent
from security_agent.notifications.exceptions import NotificationPayloadError
from security_agent.notifications.formatting import format_notification


PAYLOAD_SCHEMA_VERSION = 1
_UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_REQUIRED_KEYS = frozenset(
    {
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
    }
)
_OPTIONAL_KEYS = frozenset({"cve_id", "source", "inventory_snapshot_at"})
_ALL_KEYS = _REQUIRED_KEYS | _OPTIONAL_KEYS


def notification_event_to_payload(event: NotificationEvent) -> dict[str, Any]:
    """Serialize one event to the versioned Outbox payload contract."""
    if not isinstance(event, NotificationEvent):
        raise NotificationPayloadError("event must be a NotificationEvent.")

    return {
        "schema_version": PAYLOAD_SCHEMA_VERSION,
        "event_key": event.event_key,
        "event_type": event.event_type,
        "vulnerability_id": event.vulnerability_id,
        "inventory_snapshot_id": event.inventory_snapshot_id,
        "status": event.status.value,
        "reason_code": event.reason_code,
        "summary": event.summary,
        "input_fingerprint": event.input_fingerprint,
        "evaluated_at": _format_utc(event.evaluated_at),
        "cve_id": event.cve_id,
        "source": event.source,
        "inventory_snapshot_at": event.inventory_snapshot_at,
    }


def notification_event_from_payload(payload: Any) -> NotificationEvent:
    """Rebuild a ``NotificationEvent`` from a stored Outbox payload."""
    if not isinstance(payload, dict):
        raise NotificationPayloadError("Outbox payload must be a JSON object.")

    keys = frozenset(payload)
    missing = _REQUIRED_KEYS - keys
    if missing:
        raise NotificationPayloadError(
            "Outbox payload is missing required keys: {}.".format(
                ", ".join(sorted(missing))
            )
        )
    unknown = keys - _ALL_KEYS
    if unknown:
        raise NotificationPayloadError(
            "Outbox payload has unknown keys: {}.".format(", ".join(sorted(unknown)))
        )

    schema_version = payload["schema_version"]
    if type(schema_version) is not int or schema_version != PAYLOAD_SCHEMA_VERSION:
        raise NotificationPayloadError(
            "Outbox payload schema_version must be {}.".format(
                PAYLOAD_SCHEMA_VERSION
            )
        )

    status_value = payload["status"]
    if not isinstance(status_value, str):
        raise NotificationPayloadError("Outbox payload status must be text.")
    try:
        status = AssessmentStatus(status_value)
    except ValueError as error:
        raise NotificationPayloadError(
            "Outbox payload status is not supported."
        ) from error

    try:
        return NotificationEvent(
            event_key=_text(payload, "event_key"),
            event_type=_text(payload, "event_type"),
            vulnerability_id=_positive_int(payload, "vulnerability_id"),
            inventory_snapshot_id=_positive_int(payload, "inventory_snapshot_id"),
            status=status,
            reason_code=_text(payload, "reason_code"),
            summary=_text(payload, "summary"),
            input_fingerprint=_text(payload, "input_fingerprint"),
            evaluated_at=_utc_datetime(payload["evaluated_at"]),
            cve_id=_optional_text(payload, "cve_id"),
            source=_optional_text(payload, "source"),
            inventory_snapshot_at=_optional_timestamp(
                payload, "inventory_snapshot_at"
            ),
        )
    except NotificationEventError as error:
        raise NotificationPayloadError(
            "Outbox payload is not a valid notification event."
        ) from error


def render_notification_payload(payload: Any) -> str:
    """Render a stored payload with the existing plain-text formatter."""
    return format_notification(notification_event_from_payload(payload))


def _text(payload: dict[str, Any], name: str) -> str:
    value = payload[name]
    if not isinstance(value, str):
        raise NotificationPayloadError(
            "Outbox payload {} must be text.".format(name)
        )
    return value


def _optional_text(payload: dict[str, Any], name: str) -> str | None:
    value = payload.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise NotificationPayloadError(
            "Outbox payload {} must be text or null.".format(name)
        )
    return value


def _positive_int(payload: dict[str, Any], name: str) -> int:
    value = payload[name]
    if type(value) is not int or value <= 0:
        raise NotificationPayloadError(
            "Outbox payload {} must be a positive integer.".format(name)
        )
    return value


def _utc_datetime(value: Any) -> datetime:
    if not isinstance(value, str):
        raise NotificationPayloadError(
            "Outbox payload evaluated_at must be a canonical UTC timestamp."
        )
    try:
        parsed = datetime.strptime(value, _UTC_FORMAT)
    except ValueError as error:
        raise NotificationPayloadError(
            "Outbox payload evaluated_at must be a canonical UTC timestamp."
        ) from error
    return parsed.replace(tzinfo=timezone.utc)


def _optional_timestamp(payload: dict[str, Any], name: str) -> str | None:
    value = payload.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise NotificationPayloadError(
            "Outbox payload {} must be a canonical UTC timestamp or null.".format(
                name
            )
        )
    try:
        datetime.strptime(value, _UTC_FORMAT)
    except ValueError as error:
        raise NotificationPayloadError(
            "Outbox payload {} must be a canonical UTC timestamp or null.".format(
                name
            )
        ) from error
    return value


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


__all__ = [
    "PAYLOAD_SCHEMA_VERSION",
    "notification_event_from_payload",
    "notification_event_to_payload",
    "render_notification_payload",
]
