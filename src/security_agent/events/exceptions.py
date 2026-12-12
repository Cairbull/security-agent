"""Typed errors raised while building notification events."""


class NotificationEventError(RuntimeError):
    """Base error for notification event generation."""


class NotificationEventInputError(NotificationEventError, ValueError):
    """A notification event input is invalid."""
