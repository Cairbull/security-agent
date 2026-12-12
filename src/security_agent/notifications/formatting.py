"""Plain-text formatting for notification events.

The formatter performs no escaping and no transport calls. Telegram markup is
deliberately not used, so user-visible text is never reinterpreted as HTML.
"""

from datetime import timezone

from security_agent.events.notification import NotificationEvent
from security_agent.notifications.exceptions import (
    NotificationFormattingError,
    NotificationMessageTooLongError,
)


MAX_MESSAGE_LENGTH = 4096
UNKNOWN_VALUE = "unknown"


def format_notification(event: NotificationEvent) -> str:
    """Format one event as plain text, rejecting oversized messages.

    The limit is measured in characters (Python ``len``), not UTF-8 bytes.
    """
    if not isinstance(event, NotificationEvent):
        raise NotificationFormattingError(
            "event must be a NotificationEvent."
        )

    lines = (
        "Assessment notification",
        "Event type: {}".format(event.event_type),
        "CVE: {}".format(_optional_text(event.cve_id)),
        "Assessment status: {}".format(event.status.value.upper()),
        "Reason: {}".format(event.reason_code),
        "Summary: {}".format(event.summary),
        "Source: {}".format(_optional_text(event.source)),
        "Vulnerability ID: {}".format(event.vulnerability_id),
        "Inventory snapshot: {}".format(event.inventory_snapshot_id),
        "Inventory snapshot time: {}".format(
            _optional_text(event.inventory_snapshot_at)
        ),
        "Assessment evaluated at: {}".format(_utc_timestamp(event)),
    )
    text = "\n".join(lines)
    if len(text) > MAX_MESSAGE_LENGTH:
        raise NotificationMessageTooLongError(
            "Message is {} characters; the limit is {}.".format(
                len(text), MAX_MESSAGE_LENGTH
            )
        )
    return text


def _optional_text(value: str | None) -> str:
    return UNKNOWN_VALUE if value is None else value


def _utc_timestamp(event: NotificationEvent) -> str:
    return event.evaluated_at.astimezone(timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


__all__ = ["MAX_MESSAGE_LENGTH", "UNKNOWN_VALUE", "format_notification"]
