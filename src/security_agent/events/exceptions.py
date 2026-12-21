"""Typed errors raised while building notification events."""


class NotificationEventError(RuntimeError):
    """Base error for notification event generation."""


class NotificationEventInputError(NotificationEventError, ValueError):
    """A notification event input is invalid."""


class NotificationIdentityError(NotificationEventError, ValueError):
    """A notification identity input or stored payload is not usable."""
