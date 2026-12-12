"""Typed errors raised by Outbox persistence."""


class OutboxError(RuntimeError):
    """Base error for Outbox persistence failures."""


class OutboxTransactionError(OutboxError):
    """The caller did not provide an active physical SQLite transaction."""


class OutboxInputValidationError(OutboxError, ValueError):
    """An Outbox argument is invalid."""


class OutboxTransitionError(OutboxError):
    """A message exists but is not in a state that allows the requested change."""
