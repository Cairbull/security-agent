"""Notification formatting, payload encoding and Telegram delivery."""

from security_agent.notifications.dispatcher import (
    DispatchMessageResult,
    DispatchPolicy,
    DispatchSummary,
    NotificationDispatcher,
)
from security_agent.notifications.exceptions import (
    NotificationConfigurationError,
    NotificationDeliveryError,
    NotificationFormattingError,
    NotificationMessageTooLongError,
    NotificationPayloadError,
)
from security_agent.notifications.formatting import (
    MAX_MESSAGE_LENGTH,
    UNKNOWN_VALUE,
    format_notification,
)
from security_agent.notifications.notifier import (
    DeliveryOutcome,
    DeliveryResult,
    Notifier,
)
from security_agent.notifications.payload import (
    PAYLOAD_SCHEMA_VERSION,
    notification_event_from_payload,
    notification_event_to_payload,
    render_notification_payload,
)
from security_agent.notifications.telegram import (
    TELEGRAM_API_BASE_URL,
    TelegramNotifier,
)

__all__ = [
    "DispatchMessageResult",
    "DispatchPolicy",
    "DispatchSummary",
    "DeliveryOutcome",
    "DeliveryResult",
    "MAX_MESSAGE_LENGTH",
    "NotificationConfigurationError",
    "NotificationDeliveryError",
    "NotificationDispatcher",
    "NotificationFormattingError",
    "NotificationMessageTooLongError",
    "NotificationPayloadError",
    "Notifier",
    "PAYLOAD_SCHEMA_VERSION",
    "TELEGRAM_API_BASE_URL",
    "TelegramNotifier",
    "UNKNOWN_VALUE",
    "format_notification",
    "notification_event_from_payload",
    "notification_event_to_payload",
    "render_notification_payload",
]
