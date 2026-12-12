"""Bounded Outbox delivery loop for notifications.

The dispatcher claims due rows in short write transactions, performs HTTP only
outside those transactions and records each result in its own short transaction.
It never retries ``failed_permanent`` or ``uncertain`` rows automatically.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import random
from typing import Callable, Iterator

from sqlalchemy.engine import Connection, Engine

from security_agent.notifications.exceptions import (
    NotificationFormattingError,
    NotificationMessageTooLongError,
    NotificationPayloadError,
)
from security_agent.notifications.notifier import (
    DeliveryOutcome,
    DeliveryResult,
    Notifier,
)
from security_agent.notifications.payload import render_notification_payload
from security_agent.outbox.exceptions import OutboxTransitionError
from security_agent.outbox.store import OutboxMessageRecord, OutboxStore
from security_agent.sync.clock import Clock


logger = logging.getLogger(__name__)

_UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_CLAIM_EXPIRED_CODE = "claim_expired"
_INVALID_PAYLOAD_CODE = "invalid_payload"
_MESSAGE_TOO_LONG_CODE = "message_too_long"
_UNEXPECTED_ERROR_CODE = "dispatch_unexpected_error"
_RETRY_EXHAUSTED_CODE = "retry_exhausted"

# Additive jitter: a fraction of the scheduled delay, so spacing never drops
# below the exponential base and never exceeds the configured maximum.
_JITTER_RATIO = 0.1


@dataclass(frozen=True)
class DispatchPolicy:
    """Bounds for one delivery run."""

    batch_size: int = 10
    max_attempts: int = 5
    base_delay_seconds: int = 30
    max_delay_seconds: int = 1800
    claim_timeout_seconds: int = 900

    def __post_init__(self) -> None:
        for name in (
            "batch_size",
            "max_attempts",
            "base_delay_seconds",
            "max_delay_seconds",
            "claim_timeout_seconds",
        ):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError("{} must be a positive integer.".format(name))
        if self.base_delay_seconds > self.max_delay_seconds:
            raise ValueError(
                "base_delay_seconds must not exceed max_delay_seconds."
            )


@dataclass(frozen=True)
class DispatchSummary:
    """Message identifiers touched by one run, grouped by result."""

    recovered: tuple[int, ...] = ()
    delivered: tuple[int, ...] = ()
    retried: tuple[int, ...] = ()
    permanent: tuple[int, ...] = ()
    uncertain: tuple[int, ...] = ()
    skipped: tuple[int, ...] = ()


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


@contextmanager
def _write_transaction(engine: Engine) -> Iterator[Connection]:
    connection = engine.connect()
    connection.exec_driver_sql("BEGIN IMMEDIATE")
    try:
        yield connection
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


class NotificationDispatcher:
    """Deliver due Outbox messages once, without starting a daemon."""

    def __init__(
        self,
        engine: Engine,
        store: OutboxStore,
        notifier: Notifier,
        clock: Clock,
        *,
        policy: DispatchPolicy | None = None,
        jitter: Callable[[float], float] | None = None,
    ) -> None:
        self._engine = engine
        self._store = store
        self._notifier = notifier
        self._clock = clock
        self._policy = policy or DispatchPolicy()
        self._jitter = jitter or (
            lambda delay: random.uniform(0.0, delay * _JITTER_RATIO)
        )

    def run_once(self) -> DispatchSummary:
        """Recover stale claims, claim one due batch and process it."""
        now = self._clock.now()
        recovered = self._recover_expired(now)
        claimed = self._claim(now)

        delivered: list[int] = []
        retried: list[int] = []
        permanent: list[int] = []
        uncertain: list[int] = []
        skipped: list[int] = []

        for record in claimed:
            result = self._deliver(record)
            destination = self._record_result(record, result)
            if destination == "delivered":
                delivered.append(record.id)
            elif destination == "retried":
                retried.append(record.id)
            elif destination == "permanent":
                permanent.append(record.id)
            elif destination == "uncertain":
                uncertain.append(record.id)
            else:
                skipped.append(record.id)

        return DispatchSummary(
            recovered=recovered,
            delivered=tuple(delivered),
            retried=tuple(retried),
            permanent=tuple(permanent),
            uncertain=tuple(uncertain),
            skipped=tuple(skipped),
        )

    def _recover_expired(self, now: datetime) -> tuple[int, ...]:
        cutoff = now - timedelta(seconds=self._policy.claim_timeout_seconds)
        with _write_transaction(self._engine) as connection:
            records = self._store.recover_expired_sending(
                connection,
                claimed_before=_format_utc(cutoff),
                limit=self._policy.batch_size,
                error_code=_CLAIM_EXPIRED_CODE,
            )
        return tuple(record.id for record in records)

    def _claim(self, now: datetime) -> tuple[OutboxMessageRecord, ...]:
        with _write_transaction(self._engine) as connection:
            return self._store.claim_due(
                connection,
                now=_format_utc(now),
                limit=self._policy.batch_size,
            )

    def _deliver(self, record: OutboxMessageRecord) -> DeliveryResult:
        try:
            message = render_notification_payload(record.payload_json)
        except NotificationMessageTooLongError:
            return DeliveryResult(
                DeliveryOutcome.PERMANENT, error_code=_MESSAGE_TOO_LONG_CODE
            )
        except (NotificationFormattingError, NotificationPayloadError):
            return DeliveryResult(
                DeliveryOutcome.PERMANENT, error_code=_INVALID_PAYLOAD_CODE
            )

        try:
            return self._notifier.deliver(message)
        except Exception:
            # Do not log the exception text: a transport error may embed the
            # Telegram URL and therefore the bot token.
            logger.warning(
                "Notification delivery raised an unexpected error for outbox "
                "message %s.",
                record.id,
            )
            return DeliveryResult(
                DeliveryOutcome.UNCERTAIN, error_code=_UNEXPECTED_ERROR_CODE
            )

    def _record_result(
        self, record: OutboxMessageRecord, result: DeliveryResult
    ) -> str:
        now = self._clock.now()
        try:
            with _write_transaction(self._engine) as connection:
                if result.outcome is DeliveryOutcome.DELIVERED:
                    self._store.mark_delivered(
                        connection,
                        record.id,
                        external_id=result.external_id,
                        delivered_at=_format_utc(now),
                    )
                    return "delivered"
                if result.outcome is DeliveryOutcome.PERMANENT:
                    self._store.mark_permanent(
                        connection,
                        record.id,
                        error_code=result.error_code or "permanent_failure",
                    )
                    return "permanent"
                if result.outcome is DeliveryOutcome.UNCERTAIN:
                    self._store.mark_uncertain(
                        connection,
                        record.id,
                        error_code=result.error_code or "unknown_result",
                    )
                    return "uncertain"

                if record.attempts >= self._policy.max_attempts:
                    self._store.mark_uncertain(
                        connection,
                        record.id,
                        error_code=_RETRY_EXHAUSTED_CODE,
                    )
                    logger.warning(
                        "Outbox message %s exhausted %s delivery attempts.",
                        record.id,
                        record.attempts,
                    )
                    return "uncertain"

                delay = self._retry_delay(record.attempts, result)
                self._store.schedule_retry(
                    connection,
                    record.id,
                    next_attempt_at=_format_utc(now + timedelta(seconds=delay)),
                    error_code=result.error_code or "retryable_failure",
                )
                return "retried"
        except OutboxTransitionError:
            # A concurrent recovery or manual requeue changed the row after it
            # was claimed. Leave that decision intact.
            logger.warning(
                "Outbox message %s changed before its result was recorded.",
                record.id,
            )
            return "skipped"

    def _retry_delay(self, attempts: int, result: DeliveryResult) -> float:
        if result.retry_after_seconds is not None:
            return float(result.retry_after_seconds)

        exponent = max(1, attempts) - 1
        base = min(
            self._policy.base_delay_seconds * (2**exponent),
            self._policy.max_delay_seconds,
        )
        extra = self._jitter(base)
        if extra < 0:
            extra = 0.0
        return min(float(base) + extra, float(self._policy.max_delay_seconds))


__all__ = [
    "DispatchPolicy",
    "DispatchSummary",
    "NotificationDispatcher",
]
