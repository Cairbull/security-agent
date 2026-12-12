"""Typed errors raised while formatting and delivering notifications."""


class NotificationFormattingError(RuntimeError):
    """Base error for notification formatting."""


class NotificationMessageTooLongError(NotificationFormattingError, ValueError):
    """The formatted message exceeds the transport message limit."""


class NotificationDeliveryError(RuntimeError):
    """Base error for notification delivery setup and payload handling."""


class NotificationConfigurationError(NotificationDeliveryError, ValueError):
    """Telegram delivery settings are missing or invalid."""


class NotificationPayloadError(NotificationDeliveryError, ValueError):
    """A stored Outbox payload does not match the notification payload contract."""
