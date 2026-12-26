"""Transactional SQLite persistence for Outbox messages.

Every write requires a caller-owned physical SQLite transaction so that the
domain event and its delivery state commit together. The store never opens,
commits or rolls back a transaction.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Sequence

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection
from sqlalchemy.exc import SQLAlchemyError

from security_agent.assessment.hashing import AssessmentHashError, CanonicalJSON
from security_agent.events.notification_identity import (
    NotificationIdentityError,
    notification_content_digest_from_payload,
)
from security_agent.inventory.models import utc_timestamp
from security_agent.outbox.exceptions import (
    OutboxContentConflictError,
    OutboxInputValidationError,
    OutboxTransactionError,
    OutboxTransitionError,
)
from security_agent.outbox.models import OUTBOX_STATUSES, OutboxMessage


_UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_TABLE = OutboxMessage.__table__
_COLUMNS = tuple(column.name for column in _TABLE.columns)


@dataclass(frozen=True)
class OutboxMessageRecord:
    """One stored Outbox message as read from SQLite."""

    id: int
    event_key: str
    event_type: str
    channel: str
    priority: int
    payload_json: Any
    status: str
    attempts: int
    next_attempt_at: str
    claimed_at: str | None
    last_error_code: str | None
    delivered_at: str | None
    external_id: str | None
    created_at: str


def _record(row) -> OutboxMessageRecord:
    mapping = row._mapping
    return OutboxMessageRecord(**{name: mapping[name] for name in _COLUMNS})


def _require_sqlite_transaction(connection: Connection) -> None:
    if connection.dialect.name != "sqlite" or not connection.in_transaction():
        raise OutboxTransactionError(
            "OutboxStore requires a caller-owned SQLite transaction."
        )
    try:
        dbapi_connection = connection.connection.driver_connection
        physically_active = dbapi_connection.in_transaction
    except (AttributeError, SQLAlchemyError) as error:
        raise OutboxTransactionError(
            "Could not verify the physical SQLite transaction state."
        ) from error
    if not physically_active:
        raise OutboxTransactionError(
            "A physical SQLite transaction is required; issue BEGIN IMMEDIATE "
            "before writing Outbox messages."
        )


def _text(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise OutboxInputValidationError("{} must be a non-empty string.".format(name))
    return value


def _optional_text(name: str, value: Any) -> str | None:
    if value is None:
        return None
    return _text(name, value)


def _integer(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise OutboxInputValidationError("{} must be an integer.".format(name))
    return value


def _identity_content_matches(
    record: OutboxMessageRecord, *, event_type: str, payload_json: Any
) -> bool:
    """True only when the stored row provably carries the same identity content.

    The comparison uses the notification-equivalence fields only (delivery
    state, attempts, timestamps and external ID are irrelevant), so equivalent
    re-appends match while any changed identity field is a conflict. A
    notification payload whose identity cannot be established never proves
    equivalence and is treated as a conflict (fail closed). For payloads
    outside the notification identity schema, exact canonical payload equality
    is the equivalence test; different content stays a conflict.
    """
    if record.event_type != event_type:
        return False
    try:
        existing_digest = notification_content_digest_from_payload(
            record.payload_json
        )
        new_digest = notification_content_digest_from_payload(payload_json)
    except NotificationIdentityError:
        try:
            return (
                CanonicalJSON.dumps(CanonicalJSON.normalize(record.payload_json))
                == CanonicalJSON.dumps(CanonicalJSON.normalize(payload_json))
            )
        except (AssessmentHashError, TypeError, ValueError):
            return False
    return existing_digest == new_digest


def _positive_integer(name: str, value: Any) -> int:
    if _integer(name, value) < 1:
        raise OutboxInputValidationError("{} must be positive.".format(name))
    return value


_TERMINAL_STATUSES = ("failed_permanent", "uncertain")


def _attention_condition(timestamp: str):
    """Match terminal messages, stale claims and overdue pending rows."""
    return or_(
        _TABLE.c.status.in_(_TERMINAL_STATUSES),
        and_(
            _TABLE.c.status == "sending",
            _TABLE.c.claimed_at.is_not(None),
            _TABLE.c.claimed_at < timestamp,
        ),
        and_(
            _TABLE.c.status == "pending",
            _TABLE.c.next_attempt_at < timestamp,
        ),
    )


def _timestamp(name: str, value: Any) -> str:
    if not isinstance(value, str):
        raise OutboxInputValidationError(
            "{} must be a canonical UTC timestamp.".format(name)
        )
    try:
        datetime.strptime(value, _UTC_FORMAT)
    except ValueError as error:
        raise OutboxInputValidationError(
            "{} must use the canonical UTC timestamp format.".format(name)
        ) from error
    return value


class OutboxStore:
    """Persist and transition Outbox messages inside a caller transaction."""

    def append(
        self,
        connection: Connection,
        *,
        event_key: str,
        event_type: str,
        channel: str,
        payload_json: Any,
        priority: int = 0,
        next_attempt_at: str | None = None,
        created_at: str | None = None,
    ) -> OutboxMessageRecord:
        """Insert a message once per ``(event_key, channel)`` and return the stored row.

        When the key already exists, the stored row's event type and canonical
        identity content are verified against the new append:

        * equal content: the previously stored message is returned unchanged,
          including its delivery state, attempts, retry schedule, timestamps
          and external ID (idempotent repeat);
        * different content: :class:`OutboxContentConflictError` is raised and
          the caller must roll back. An existing event with different content
          is never silently returned.

        A payload whose identity content cannot be established never proves
        equivalence and is treated as a conflict (fail closed).
        """
        _require_sqlite_transaction(connection)
        key = _text("event_key", event_key)
        kind = _text("event_type", event_type)
        target = _text("channel", channel)
        rank = _integer("priority", priority)
        timestamp = _timestamp("created_at", created_at or utc_timestamp())
        due_at = _timestamp("next_attempt_at", next_attempt_at or timestamp)

        existing = connection.execute(
            select(_TABLE).where(_TABLE.c.event_key == key, _TABLE.c.channel == target)
        ).one_or_none()
        if existing is not None:
            record = _record(existing)
            if not _identity_content_matches(
                record, event_type=kind, payload_json=payload_json
            ):
                raise OutboxContentConflictError(
                    "Outbox event key '{}' already exists with different "
                    "content.".format(key)
                )
            return record

        connection.execute(
            sqlite_insert(_TABLE)
            .values(
                event_key=key,
                event_type=kind,
                channel=target,
                priority=rank,
                payload_json=payload_json,
                status="pending",
                attempts=0,
                next_attempt_at=due_at,
                claimed_at=None,
                last_error_code=None,
                delivered_at=None,
                external_id=None,
                created_at=timestamp,
            )
            .on_conflict_do_nothing(index_elements=["event_key", "channel"])
        )
        return _record(
            connection.execute(
                select(_TABLE).where(
                    _TABLE.c.event_key == key, _TABLE.c.channel == target
                )
            ).one()
        )

    def get_by_id(
        self, connection: Connection, message_id: int
    ) -> OutboxMessageRecord | None:
        """Return one message without requiring a transaction."""
        identifier = _positive_integer("message_id", message_id)
        row = connection.execute(
            select(_TABLE).where(_TABLE.c.id == identifier)
        ).one_or_none()
        return None if row is None else _record(row)

    def list_messages(
        self,
        connection: Connection,
        *,
        status: str | None = None,
        limit: int = 20,
    ) -> tuple[OutboxMessageRecord, ...]:
        """Return stored messages for inspection, newest first."""
        batch_size = _positive_integer("limit", limit)
        statement = select(_TABLE).order_by(_TABLE.c.id.desc()).limit(batch_size)
        if status is not None:
            if status not in OUTBOX_STATUSES:
                raise OutboxInputValidationError(
                    "status must be one of: {}.".format(", ".join(OUTBOX_STATUSES))
                )
            statement = statement.where(_TABLE.c.status == status)
        return tuple(_record(row) for row in connection.execute(statement))

    def list_due(
        self, connection: Connection, *, now: str, limit: int
    ) -> tuple[OutboxMessageRecord, ...]:
        """Return due pending messages without claiming or changing them."""
        timestamp = _timestamp("now", now)
        batch_size = _positive_integer("limit", limit)
        rows = connection.execute(
            select(_TABLE)
            .where(
                _TABLE.c.status == "pending",
                _TABLE.c.next_attempt_at <= timestamp,
            )
            .order_by(_TABLE.c.next_attempt_at, _TABLE.c.id)
            .limit(batch_size)
        )
        return tuple(_record(row) for row in rows)

    def count_by_status(self, connection: Connection) -> dict[str, int]:
        """Return stored message counts for every Outbox status."""
        counts = {status: 0 for status in OUTBOX_STATUSES}
        rows = connection.execute(
            select(_TABLE.c.status, func.count()).group_by(_TABLE.c.status)
        )
        for status, count in rows:
            counts[status] = int(count)
        return counts

    def count_attention(
        self, connection: Connection, *, cutoff: str
    ) -> int:
        """Count messages needing operator attention at ``cutoff``."""
        timestamp = _timestamp("cutoff", cutoff)
        return int(
            connection.execute(
                select(func.count())
                .select_from(_TABLE)
                .where(_attention_condition(timestamp))
            ).scalar_one()
        )

    def list_attention(
        self, connection: Connection, *, cutoff: str, limit: int = 20
    ) -> tuple[OutboxMessageRecord, ...]:
        """Return messages needing attention, oldest id first."""
        timestamp = _timestamp("cutoff", cutoff)
        batch_size = _positive_integer("limit", limit)
        rows = connection.execute(
            select(_TABLE)
            .where(_attention_condition(timestamp))
            .order_by(_TABLE.c.id.asc())
            .limit(batch_size)
        )
        return tuple(_record(row) for row in rows)

    def claim_due(
        self, connection: Connection, *, now: str, limit: int
    ) -> tuple[OutboxMessageRecord, ...]:
        """Atomically move due pending messages to ``sending`` and count the attempt."""
        _require_sqlite_transaction(connection)
        timestamp = _timestamp("now", now)
        batch_size = _positive_integer("limit", limit)

        due_ids = tuple(
            connection.execute(
                select(_TABLE.c.id)
                .where(
                    _TABLE.c.status == "pending",
                    _TABLE.c.next_attempt_at <= timestamp,
                )
                .order_by(_TABLE.c.next_attempt_at, _TABLE.c.id)
                .limit(batch_size)
            ).scalars()
        )
        if not due_ids:
            return ()
        connection.execute(
            update(_TABLE)
            .where(
                _TABLE.c.id.in_(due_ids),
                _TABLE.c.status == "pending",
                _TABLE.c.next_attempt_at <= timestamp,
            )
            .values(
                status="sending",
                attempts=_TABLE.c.attempts + 1,
                claimed_at=timestamp,
            )
        )
        rows = connection.execute(
            select(_TABLE)
            .where(
                _TABLE.c.id.in_(due_ids),
                _TABLE.c.status == "sending",
                _TABLE.c.claimed_at == timestamp,
            )
            .order_by(_TABLE.c.next_attempt_at, _TABLE.c.id)
        )
        return tuple(_record(row) for row in rows)

    def recover_expired_sending(
        self,
        connection: Connection,
        *,
        claimed_before: str,
        limit: int = 100,
        error_code: str = "claim_expired",
    ) -> tuple[OutboxMessageRecord, ...]:
        """Park claims older than ``claimed_before`` as ``uncertain``.

        A sender that died after claiming may or may not have transmitted the
        message. Recovery never makes such a row pending again: it is parked for
        explicit manual review and ``requeue``.
        """
        _require_sqlite_transaction(connection)
        cutoff = _timestamp("claimed_before", claimed_before)
        batch_size = _positive_integer("limit", limit)
        code = _text("error_code", error_code)

        expired_ids = tuple(
            connection.execute(
                select(_TABLE.c.id)
                .where(
                    _TABLE.c.status == "sending",
                    _TABLE.c.claimed_at.is_not(None),
                    _TABLE.c.claimed_at <= cutoff,
                )
                .order_by(_TABLE.c.claimed_at, _TABLE.c.id)
                .limit(batch_size)
            ).scalars()
        )
        if not expired_ids:
            return ()
        connection.execute(
            update(_TABLE)
            .where(
                _TABLE.c.id.in_(expired_ids),
                _TABLE.c.status == "sending",
                _TABLE.c.claimed_at.is_not(None),
                _TABLE.c.claimed_at <= cutoff,
            )
            .values(status="uncertain", last_error_code=code)
        )
        rows = connection.execute(
            select(_TABLE)
            .where(_TABLE.c.id.in_(expired_ids))
            .order_by(_TABLE.c.claimed_at, _TABLE.c.id)
        )
        return tuple(_record(row) for row in rows)

    def mark_delivered(
        self,
        connection: Connection,
        message_id: int,
        *,
        external_id: str | None = None,
        delivered_at: str | None = None,
    ) -> OutboxMessageRecord:
        """Record a confirmed delivery of a claimed message."""
        return self._transition(
            connection,
            message_id,
            expected=("sending",),
            values={
                "status": "delivered",
                "delivered_at": _timestamp(
                    "delivered_at", delivered_at or utc_timestamp()
                ),
                "external_id": _optional_text("external_id", external_id),
            },
        )

    def schedule_retry(
        self,
        connection: Connection,
        message_id: int,
        *,
        next_attempt_at: str,
        error_code: str | None = None,
    ) -> OutboxMessageRecord:
        """Return a claimed message to ``pending`` after a transient failure."""
        return self._transition(
            connection,
            message_id,
            expected=("sending",),
            values={
                "status": "pending",
                "next_attempt_at": _timestamp("next_attempt_at", next_attempt_at),
                "claimed_at": None,
                "last_error_code": _optional_text("error_code", error_code),
            },
        )

    def mark_permanent(
        self,
        connection: Connection,
        message_id: int,
        *,
        error_code: str | None = None,
    ) -> OutboxMessageRecord:
        """Stop automatic retries after a permanent delivery failure."""
        return self._transition(
            connection,
            message_id,
            expected=("sending",),
            values={
                "status": "failed_permanent",
                "last_error_code": _optional_text("error_code", error_code),
            },
        )

    def mark_uncertain(
        self,
        connection: Connection,
        message_id: int,
        *,
        error_code: str | None = None,
    ) -> OutboxMessageRecord:
        """Park a claimed message whose delivery outcome cannot be known."""
        return self._transition(
            connection,
            message_id,
            expected=("sending",),
            values={
                "status": "uncertain",
                "last_error_code": _optional_text("error_code", error_code),
            },
        )

    def requeue(
        self,
        connection: Connection,
        message_id: int,
        *,
        next_attempt_at: str | None = None,
        error_code: str | None = None,
    ) -> OutboxMessageRecord:
        """Manually retry a message parked in ``uncertain`` or ``failed_permanent``."""
        values: dict[str, Any] = {
            "status": "pending",
            "claimed_at": None,
            "next_attempt_at": _timestamp(
                "next_attempt_at", next_attempt_at or utc_timestamp()
            ),
        }
        if error_code is not None:
            values["last_error_code"] = _text("error_code", error_code)
        return self._transition(
            connection,
            message_id,
            expected=("uncertain", "failed_permanent"),
            values=values,
        )

    def _transition(
        self,
        connection: Connection,
        message_id: int,
        *,
        expected: Sequence[str],
        values: dict[str, Any],
    ) -> OutboxMessageRecord:
        _require_sqlite_transaction(connection)
        identifier = _positive_integer("message_id", message_id)
        result = connection.execute(
            update(_TABLE)
            .where(
                _TABLE.c.id == identifier,
                _TABLE.c.status.in_(tuple(expected)),
            )
            .values(**values)
        )
        if result.rowcount != 1:
            raise OutboxTransitionError(
                "Outbox message {} cannot move from {}.".format(
                    identifier, "/".join(expected)
                )
            )
        row = connection.execute(
            select(_TABLE).where(_TABLE.c.id == identifier)
        ).one()
        return _record(row)
