"""Transport-neutral delivery contract for notification messages.

A notifier classifies one delivery attempt; it never touches the Outbox or
decides retry timing. The dispatcher owns persistence and scheduling.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable

from security_agent.notifications.exceptions import NotificationDeliveryError


class DeliveryOutcome(str, Enum):
    """Classified outcome of one delivery attempt."""

    DELIVERED = "delivered"
    RETRYABLE = "retryable"
    PERMANENT = "permanent"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True)
class DeliveryResult:
    """Outcome of one delivery attempt with a safe, transport-specific code.

    ``error_code`` never contains credentials or response bodies; it is safe to
    store in ``outbox_message.last_error_code`` and to print in the CLI.
    """

    outcome: DeliveryOutcome
    external_id: str | None = None
    error_code: str | None = None
    retry_after_seconds: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, DeliveryOutcome):
            raise NotificationDeliveryError("outcome must be a DeliveryOutcome.")
        if self.external_id is not None and (
            not isinstance(self.external_id, str) or not self.external_id.strip()
        ):
            raise NotificationDeliveryError(
                "external_id must be non-empty text when present."
            )
        if self.error_code is not None and (
            not isinstance(self.error_code, str) or not self.error_code.strip()
        ):
            raise NotificationDeliveryError(
                "error_code must be non-empty text when present."
            )
        if self.retry_after_seconds is not None and (
            type(self.retry_after_seconds) is not int
            or self.retry_after_seconds < 0
        ):
            raise NotificationDeliveryError(
                "retry_after_seconds must be a non-negative integer when present."
            )


@runtime_checkable
class Notifier(Protocol):
    """Deliver one already formatted plain-text message."""

    def deliver(self, message: str) -> DeliveryResult:
        """Attempt one delivery and return its classified outcome."""
        ...


__all__ = [
    "DeliveryOutcome",
    "DeliveryResult",
    "Notifier",
]
