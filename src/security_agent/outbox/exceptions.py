"""Typed errors raised by Outbox persistence."""


class OutboxError(RuntimeError):
    """Base error for Outbox persistence failures."""


class OutboxTransactionError(OutboxError):
    """The caller did not provide an active physical SQLite transaction."""


class OutboxInputValidationError(OutboxError, ValueError):
    """An Outbox argument is invalid."""


class OutboxTransitionError(OutboxError):
    """A message exists but is not in a state that allows the requested change."""


class OutboxContentConflictError(OutboxError):
    """An existing event key already carries different content.

    A repeated append must never silently return an existing event whose
    identity content differs from the new one; the caller rolls back.
    """
