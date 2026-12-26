from contextlib import contextmanager

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from security_agent.outbox.exceptions import (
    OutboxContentConflictError,
    OutboxInputValidationError,
    OutboxTransactionError,
    OutboxTransitionError,
)
from security_agent.outbox.store import OutboxStore


NOW = "2026-01-02T03:04:05.123456Z"
PAST = "2026-01-02T03:00:00.000000Z"
FUTURE = "2026-01-03T03:04:05.123456Z"


@contextmanager
def _write(engine, *, commit=True):
    connection = engine.connect()
    connection.exec_driver_sql("BEGIN IMMEDIATE")
    try:
        yield connection
        if commit:
            connection.commit()
        else:
            connection.rollback()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def _count(engine):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT COUNT(*) FROM outbox_message")
        ).scalar_one()


def _append(store, engine, **overrides):
    values = {
        "event_key": "vulnerability:1:first_seen",
        "event_type": "NEW_VULNERABILITY",
        "channel": "telegram",
        "payload_json": {"vulnerability_id": 1},
        "next_attempt_at": PAST,
        "created_at": PAST,
    }
    values.update(overrides)
    with _write(engine) as connection:
        return store.append(connection, **values)


def _claim(store, engine, *, now=NOW, limit=10):
    with _write(engine) as connection:
        return store.claim_due(connection, now=now, limit=limit)


def test_append_stores_pending_message(inventory_engine):
    store = OutboxStore()

    message = _append(store, inventory_engine)

    assert message.id > 0
    assert message.status == "pending"
    assert message.attempts == 0
    assert message.priority == 0
    assert message.claimed_at is None
    assert message.delivered_at is None
    assert message.external_id is None
    assert message.payload_json == {"vulnerability_id": 1}
    assert message.next_attempt_at == PAST
    assert message.created_at == PAST


def test_append_is_idempotent_per_event_key_and_channel(inventory_engine):
    store = OutboxStore()

    first = _append(store, inventory_engine)
    repeated = _append(store, inventory_engine)

    assert repeated.id == first.id
    assert _count(inventory_engine) == 1
    with inventory_engine.connect() as connection:
        stored = store.get_by_id(connection, first.id)
    assert stored.event_type == "NEW_VULNERABILITY"
    assert stored.payload_json == {"vulnerability_id": 1}


def test_append_with_different_content_under_the_same_key_raises_conflict(
    inventory_engine,
):
    # A repeated append must never silently return an existing event with
    # different content: the conflict rolls the caller's transaction back.
    store = OutboxStore()

    first = _append(store, inventory_engine)

    with pytest.raises(OutboxContentConflictError):
        _append(
            store,
            inventory_engine,
            event_type="VULNERABILITY_UPDATED",
            payload_json={"changed": True},
        )
    with pytest.raises(OutboxContentConflictError):
        _append(store, inventory_engine, payload_json={"changed": True})

    assert _count(inventory_engine) == 1
    with inventory_engine.connect() as connection:
        stored = store.get_by_id(connection, first.id)
    assert stored.event_type == "NEW_VULNERABILITY"
    assert stored.payload_json == {"vulnerability_id": 1}


def test_same_event_key_on_another_channel_is_a_new_message(inventory_engine):
    store = OutboxStore()

    telegram = _append(store, inventory_engine)
    email = _append(store, inventory_engine, channel="email")

    assert email.id != telegram.id
    assert (telegram.channel, email.channel) == ("telegram", "email")
    assert _count(inventory_engine) == 2


def test_get_by_id_returns_none_for_unknown_message(inventory_engine):
    store = OutboxStore()
    with inventory_engine.connect() as connection:
        assert store.get_by_id(connection, 12345) is None


def test_append_requires_external_transaction(inventory_engine):
    store = OutboxStore()

    with inventory_engine.connect() as connection:
        with pytest.raises(OutboxTransactionError):
            store.append(
                connection,
                event_key="vulnerability:1:first_seen",
                event_type="NEW_VULNERABILITY",
                channel="telegram",
                payload_json={},
            )
    assert _count(inventory_engine) == 0


def test_rollback_removes_appended_message(inventory_engine):
    store = OutboxStore()

    with _write(inventory_engine, commit=False) as connection:
        store.append(
            connection,
            event_key="vulnerability:1:first_seen",
            event_type="NEW_VULNERABILITY",
            channel="telegram",
            payload_json={},
            created_at=PAST,
            next_attempt_at=PAST,
        )
    assert _count(inventory_engine) == 0


def test_claim_due_selects_only_due_pending_messages(inventory_engine):
    store = OutboxStore()
    already_claimed = _append(store, inventory_engine, event_key="event:sending")
    _claim(store, inventory_engine)
    with _write(inventory_engine) as connection:
        store.mark_delivered(connection, already_claimed.id)
    due = _append(store, inventory_engine, event_key="event:due")
    _append(store, inventory_engine, event_key="event:future", next_attempt_at=FUTURE)

    claimed = _claim(store, inventory_engine)

    assert [message.event_key for message in claimed] == ["event:due"]
    assert claimed[0].id == due.id
    assert already_claimed.id not in {message.id for message in claimed}


def test_claim_due_orders_by_due_time_then_id(inventory_engine):
    store = OutboxStore()
    later = _append(store, inventory_engine, event_key="event:later", next_attempt_at=NOW)
    earlier = _append(
        store, inventory_engine, event_key="event:earlier", next_attempt_at=PAST
    )
    same_time = _append(
        store, inventory_engine, event_key="event:same-time", next_attempt_at=NOW
    )

    claimed = _claim(store, inventory_engine)

    assert [message.id for message in claimed] == [
        earlier.id,
        later.id,
        same_time.id,
    ]


def test_claim_due_respects_limit(inventory_engine):
    store = OutboxStore()
    for index in range(3):
        _append(store, inventory_engine, event_key="event:{}".format(index))

    claimed = _claim(store, inventory_engine, limit=2)

    assert len(claimed) == 2
    assert _count(inventory_engine) == 3
    still_pending = _claim(store, inventory_engine, limit=2)
    assert len(still_pending) == 1


def test_claim_marks_sending_and_counts_attempt(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)

    claimed = _claim(store, inventory_engine)
    again = _claim(store, inventory_engine)

    assert [record.status for record in claimed] == ["sending"]
    assert claimed[0].attempts == 1
    assert claimed[0].claimed_at == NOW
    assert again == ()
    with inventory_engine.connect() as connection:
        stored = store.get_by_id(connection, message.id)
    assert (stored.status, stored.attempts) == ("sending", 1)


def test_claim_due_returns_nothing_when_nothing_is_due(inventory_engine):
    store = OutboxStore()
    _append(store, inventory_engine, next_attempt_at=FUTURE)

    assert _claim(store, inventory_engine) == ()


def test_mark_delivered_records_delivery(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)

    with _write(inventory_engine) as connection:
        delivered = store.mark_delivered(
            connection, message.id, external_id="tg:42", delivered_at=NOW
        )

    assert delivered.status == "delivered"
    assert delivered.delivered_at == NOW
    assert delivered.external_id == "tg:42"
    assert delivered.attempts == 1
    assert _claim(store, inventory_engine) == ()


def test_delivered_message_cannot_be_delivered_again(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)
    with _write(inventory_engine) as connection:
        store.mark_delivered(connection, message.id)

    with pytest.raises(OutboxTransitionError):
        with _write(inventory_engine) as connection:
            store.mark_delivered(connection, message.id)


def test_repeated_append_does_not_reset_delivery_state(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)
    with _write(inventory_engine) as connection:
        store.mark_delivered(connection, message.id)

    repeated = _append(store, inventory_engine)

    assert repeated.id == message.id
    assert repeated.status == "delivered"


def test_schedule_retry_returns_message_to_pending(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)

    with _write(inventory_engine) as connection:
        retried = store.schedule_retry(
            connection,
            message.id,
            next_attempt_at=FUTURE,
            error_code="telegram_timeout",
        )

    assert retried.status == "pending"
    assert retried.next_attempt_at == FUTURE
    assert retried.claimed_at is None
    assert retried.last_error_code == "telegram_timeout"
    assert retried.attempts == 1
    assert _claim(store, inventory_engine) == ()


def test_retried_message_is_claimable_after_its_next_attempt(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)
    with _write(inventory_engine) as connection:
        store.schedule_retry(connection, message.id, next_attempt_at=FUTURE)

    claimed = _claim(store, inventory_engine, now=FUTURE)

    assert [record.id for record in claimed] == [message.id]
    assert claimed[0].attempts == 2


def test_mark_permanent_stops_automatic_retries(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)

    with _write(inventory_engine) as connection:
        failed = store.mark_permanent(
            connection, message.id, error_code="telegram_bad_request"
        )

    assert failed.status == "failed_permanent"
    assert failed.last_error_code == "telegram_bad_request"
    assert failed.claimed_at == NOW
    assert _claim(store, inventory_engine) == ()


def test_mark_uncertain_parks_message(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)

    with _write(inventory_engine) as connection:
        uncertain = store.mark_uncertain(
            connection, message.id, error_code="telegram_unknown_result"
        )

    assert uncertain.status == "uncertain"
    assert uncertain.last_error_code == "telegram_unknown_result"
    assert _claim(store, inventory_engine) == ()


@pytest.mark.parametrize("status", ["uncertain", "failed_permanent"])
def test_requeue_makes_parked_message_claimable_again(inventory_engine, status):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)
    with _write(inventory_engine) as connection:
        if status == "uncertain":
            store.mark_uncertain(connection, message.id, error_code="telegram_unknown_result")
        else:
            store.mark_permanent(connection, message.id, error_code="telegram_bad_request")

    with _write(inventory_engine) as connection:
        requeued = store.requeue(connection, message.id, next_attempt_at=NOW)

    assert requeued.status == "pending"
    assert requeued.claimed_at is None
    assert requeued.next_attempt_at == NOW
    assert requeued.attempts == 1
    assert requeued.last_error_code is not None

    claimed = _claim(store, inventory_engine)
    assert [record.id for record in claimed] == [message.id]
    assert claimed[0].attempts == 2


def test_requeue_accepts_an_explicit_error_code(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)
    with _write(inventory_engine) as connection:
        store.mark_uncertain(connection, message.id)

    with _write(inventory_engine) as connection:
        requeued = store.requeue(
            connection, message.id, next_attempt_at=NOW, error_code="manual_retry"
        )

    assert requeued.last_error_code == "manual_retry"


@pytest.mark.parametrize("status", ["pending", "sending", "delivered"])
def test_requeue_rejects_other_states(inventory_engine, status):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    if status in ("sending", "delivered"):
        _claim(store, inventory_engine)
    if status == "delivered":
        with _write(inventory_engine) as connection:
            store.mark_delivered(connection, message.id)

    with pytest.raises(OutboxTransitionError):
        with _write(inventory_engine) as connection:
            store.requeue(connection, message.id, next_attempt_at=NOW)


@pytest.mark.parametrize(
    "operation",
    ["mark_delivered", "schedule_retry", "mark_permanent", "mark_uncertain", "requeue"],
)
def test_transitions_reject_pending_message(inventory_engine, operation):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    arguments = {"next_attempt_at": NOW} if operation in ("schedule_retry", "requeue") else {}

    with pytest.raises(OutboxTransitionError):
        with _write(inventory_engine) as connection:
            getattr(store, operation)(connection, message.id, **arguments)


def test_transitions_reject_unknown_message(inventory_engine):
    store = OutboxStore()

    with pytest.raises(OutboxTransitionError):
        with _write(inventory_engine) as connection:
            store.mark_uncertain(connection, 9999)


def test_writes_require_external_transaction(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)

    with inventory_engine.connect() as connection:
        with pytest.raises(OutboxTransactionError):
            store.append(
                connection,
                event_key="event:other",
                event_type="NEW_VULNERABILITY",
                channel="telegram",
                payload_json={},
            )
        with pytest.raises(OutboxTransactionError):
            store.claim_due(connection, now=NOW, limit=1)
        with pytest.raises(OutboxTransactionError):
            store.mark_delivered(connection, message.id)
        with pytest.raises(OutboxTransactionError):
            store.schedule_retry(connection, message.id, next_attempt_at=NOW)
        with pytest.raises(OutboxTransactionError):
            store.mark_permanent(connection, message.id)
        with pytest.raises(OutboxTransactionError):
            store.mark_uncertain(connection, message.id)
        with pytest.raises(OutboxTransactionError):
            store.requeue(connection, message.id)

    with inventory_engine.connect() as connection:
        stored = store.get_by_id(connection, message.id)
    assert stored.status == "sending"
    assert stored.attempts == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {"event_key": ""},
        {"event_key": "   "},
        {"event_key": None},
        {"event_type": ""},
        {"event_type": None},
        {"channel": ""},
        {"channel": None},
        {"priority": "high"},
        {"priority": True},
        {"created_at": "2026-01-02 03:04:05.123456"},
        {"next_attempt_at": "2026-01-02T03:04:05Z"},
    ],
)
def test_append_rejects_invalid_input(inventory_engine, overrides):
    store = OutboxStore()
    values = {
        "event_key": "event:1",
        "event_type": "NEW_VULNERABILITY",
        "channel": "telegram",
        "payload_json": {},
    }
    values.update(overrides)

    with pytest.raises(OutboxInputValidationError):
        with _write(inventory_engine) as connection:
            store.append(connection, **values)
    assert _count(inventory_engine) == 0


@pytest.mark.parametrize("limit", [0, -1, True, "1"])
def test_claim_due_rejects_invalid_limit(inventory_engine, limit):
    store = OutboxStore()

    with pytest.raises(OutboxInputValidationError):
        with _write(inventory_engine) as connection:
            store.claim_due(connection, now=NOW, limit=limit)


@pytest.mark.parametrize("now", ["2026-01-02T03:04:05Z", "not-a-timestamp", None])
def test_claim_due_rejects_invalid_now(inventory_engine, now):
    store = OutboxStore()

    with pytest.raises(OutboxInputValidationError):
        with _write(inventory_engine) as connection:
            store.claim_due(connection, now=now, limit=1)


@pytest.mark.parametrize("message_id", [0, -1, True, "1"])
def test_get_by_id_rejects_invalid_identifier(inventory_engine, message_id):
    store = OutboxStore()
    with inventory_engine.connect() as connection:
        with pytest.raises(OutboxInputValidationError):
            store.get_by_id(connection, message_id)


def test_invalid_transition_arguments_roll_back(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    _claim(store, inventory_engine)

    with pytest.raises(OutboxInputValidationError):
        with _write(inventory_engine) as connection:
            store.schedule_retry(connection, message.id, next_attempt_at="tomorrow")

    with inventory_engine.connect() as connection:
        stored = store.get_by_id(connection, message.id)
    assert stored.status == "sending"
    assert stored.next_attempt_at == PAST


def test_list_messages_returns_newest_first_and_respects_limit(inventory_engine):
    store = OutboxStore()
    first = _append(store, inventory_engine, event_key="event:1")
    second = _append(store, inventory_engine, event_key="event:2")
    third = _append(store, inventory_engine, event_key="event:3")

    with inventory_engine.connect() as connection:
        all_messages = store.list_messages(connection)
        limited = store.list_messages(connection, limit=2)

    assert [message.id for message in all_messages] == [
        third.id,
        second.id,
        first.id,
    ]
    assert [message.id for message in limited] == [third.id, second.id]


def test_list_messages_filters_by_status(inventory_engine):
    store = OutboxStore()
    sending = _append(store, inventory_engine, event_key="event:sending")
    pending = _append(store, inventory_engine, event_key="event:pending")
    _claim(store, inventory_engine, limit=1)

    with inventory_engine.connect() as connection:
        only_sending = store.list_messages(connection, status="sending")
        only_pending = store.list_messages(connection, status="pending")

    assert [message.id for message in only_sending] == [sending.id]
    assert [message.id for message in only_pending] == [pending.id]


@pytest.mark.parametrize("status", ["", "queued", True])
def test_list_messages_rejects_an_unknown_status(inventory_engine, status):
    store = OutboxStore()

    with pytest.raises(OutboxInputValidationError):
        with inventory_engine.connect() as connection:
            store.list_messages(connection, status=status)


@pytest.mark.parametrize("limit", [0, -1, True, "1"])
def test_list_messages_rejects_an_invalid_limit(inventory_engine, limit):
    store = OutboxStore()

    with pytest.raises(OutboxInputValidationError):
        with inventory_engine.connect() as connection:
            store.list_messages(connection, limit=limit)


def test_list_due_returns_pending_messages_in_due_order(inventory_engine):
    store = OutboxStore()
    later = _append(store, inventory_engine, event_key="event:later", next_attempt_at=NOW)
    earlier = _append(
        store, inventory_engine, event_key="event:earlier", next_attempt_at=PAST
    )
    _append(
        store, inventory_engine, event_key="event:future", next_attempt_at=FUTURE
    )

    with inventory_engine.connect() as connection:
        due = store.list_due(connection, now=NOW, limit=10)

    assert [message.id for message in due] == [earlier.id, later.id]


def test_list_due_does_not_claim_or_change_messages(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)

    with inventory_engine.connect() as connection:
        due = store.list_due(connection, now=NOW, limit=10)

    assert [record.id for record in due] == [message.id]
    assert due[0].status == "pending"
    assert due[0].attempts == 0
    assert due[0].claimed_at is None

    claimed = _claim(store, inventory_engine)
    assert claimed[0].attempts == 1


def test_list_due_excludes_messages_that_are_already_sending(inventory_engine):
    store = OutboxStore()
    _append(store, inventory_engine, event_key="event:claimed")
    _claim(store, inventory_engine)

    with inventory_engine.connect() as connection:
        assert store.list_due(connection, now=NOW, limit=10) == ()


def test_list_due_respects_limit(inventory_engine):
    store = OutboxStore()
    for index in range(3):
        _append(store, inventory_engine, event_key="event:{}".format(index))

    with inventory_engine.connect() as connection:
        due = store.list_due(connection, now=NOW, limit=2)

    assert len(due) == 2


@pytest.mark.parametrize("now", ["2026-01-02T03:04:05Z", "not-a-timestamp", None])
def test_list_due_rejects_invalid_now(inventory_engine, now):
    store = OutboxStore()

    with pytest.raises(OutboxInputValidationError):
        with inventory_engine.connect() as connection:
            store.list_due(connection, now=now, limit=1)


def test_recover_expired_sending_parks_only_stale_claims(inventory_engine):
    store = OutboxStore()
    stale = _append(store, inventory_engine, event_key="event:stale")
    fresh = _append(store, inventory_engine, event_key="event:fresh")
    with _write(inventory_engine) as connection:
        store.claim_due(connection, now=PAST, limit=1)
        store.claim_due(connection, now=NOW, limit=1)

    with _write(inventory_engine) as connection:
        recovered = store.recover_expired_sending(
            connection, claimed_before="2026-01-02T03:04:05.123455Z", limit=10
        )

    assert [message.id for message in recovered] == [stale.id]
    assert recovered[0].status == "uncertain"
    assert recovered[0].last_error_code == "claim_expired"
    assert recovered[0].attempts == 1
    with inventory_engine.connect() as connection:
        assert store.get_by_id(connection, fresh.id).status == "sending"


def test_recover_expired_sending_leaves_pending_and_delivered_untouched(
    inventory_engine,
):
    store = OutboxStore()
    delivered = _append(store, inventory_engine, event_key="event:delivered")
    pending = _append(store, inventory_engine, event_key="event:pending")
    _claim(store, inventory_engine, limit=1)
    with _write(inventory_engine) as connection:
        store.mark_delivered(connection, delivered.id)

    with _write(inventory_engine) as connection:
        recovered = store.recover_expired_sending(
            connection, claimed_before=FUTURE, limit=10
        )

    assert recovered == ()
    with inventory_engine.connect() as connection:
        assert store.get_by_id(connection, pending.id).status == "pending"
        assert store.get_by_id(connection, delivered.id).status == "delivered"


def test_recover_expired_sending_respects_limit(inventory_engine):
    store = OutboxStore()
    for index in range(3):
        _append(store, inventory_engine, event_key="event:{}".format(index))
    with _write(inventory_engine) as connection:
        store.claim_due(connection, now=PAST, limit=10)

    with _write(inventory_engine) as connection:
        recovered = store.recover_expired_sending(
            connection, claimed_before=NOW, limit=2
        )

    assert len(recovered) == 2
    with inventory_engine.connect() as connection:
        assert len(store.list_messages(connection, status="sending")) == 1
        assert len(store.list_messages(connection, status="uncertain")) == 2


def test_recover_expired_sending_never_returns_a_message_to_pending(
    inventory_engine,
):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    with _write(inventory_engine) as connection:
        store.claim_due(connection, now=PAST, limit=1)

    with _write(inventory_engine) as connection:
        store.recover_expired_sending(connection, claimed_before=NOW, limit=10)

    assert _claim(store, inventory_engine) == ()
    with inventory_engine.connect() as connection:
        assert store.get_by_id(connection, message.id).status == "uncertain"


def test_recover_expired_sending_accepts_a_custom_error_code(inventory_engine):
    store = OutboxStore()
    message = _append(store, inventory_engine)
    with _write(inventory_engine) as connection:
        store.claim_due(connection, now=PAST, limit=1)

    with _write(inventory_engine) as connection:
        recovered = store.recover_expired_sending(
            connection,
            claimed_before=NOW,
            limit=10,
            error_code="stale_claim",
        )

    assert recovered[0].last_error_code == "stale_claim"
    with inventory_engine.connect() as connection:
        assert store.get_by_id(connection, message.id).last_error_code == "stale_claim"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"claimed_before": "2026-01-02T03:04:05Z"},
        {"claimed_before": NOW, "limit": 0},
        {"claimed_before": NOW, "limit": True},
        {"claimed_before": NOW, "limit": 1, "error_code": ""},
        {"claimed_before": NOW, "limit": 1, "error_code": None},
    ],
)
def test_recover_expired_sending_rejects_invalid_arguments(
    inventory_engine, kwargs
):
    store = OutboxStore()

    with pytest.raises(OutboxInputValidationError):
        with _write(inventory_engine) as connection:
            store.recover_expired_sending(connection, **kwargs)


def test_recover_expired_sending_requires_external_transaction(inventory_engine):
    store = OutboxStore()

    with inventory_engine.connect() as connection:
        with pytest.raises(OutboxTransactionError):
            store.recover_expired_sending(connection, claimed_before=NOW)


def test_database_constraints_are_enforced_for_model_inserts(inventory_engine):
    from security_agent.outbox.models import OutboxMessage

    with pytest.raises(IntegrityError):
        with inventory_engine.begin() as connection:
            connection.execute(
                OutboxMessage.__table__.insert().values(
                    event_key="event:1",
                    event_type="NEW_VULNERABILITY",
                    channel="telegram",
                    priority=0,
                    payload_json={},
                    status="queued",
                    attempts=0,
                    next_attempt_at=PAST,
                    created_at=PAST,
                )
            )


def test_count_by_status_and_attention_queries(inventory_engine):
    store = OutboxStore()
    with inventory_engine.connect() as connection:
        empty = store.count_by_status(connection)
    assert empty == {
        "pending": 0,
        "sending": 0,
        "delivered": 0,
        "failed_permanent": 0,
        "uncertain": 0,
    }

    stale_sending = _append(store, inventory_engine, event_key="event:stale")
    with _write(inventory_engine) as connection:
        store.claim_due(connection, now=PAST, limit=1)

    exact_sending = _append(store, inventory_engine, event_key="event:exact-sending")
    with _write(inventory_engine) as connection:
        store.claim_due(connection, now=NOW, limit=1)

    delivered = _append(store, inventory_engine, event_key="event:delivered")
    with _write(inventory_engine) as connection:
        store.claim_due(connection, now=NOW, limit=1)
        store.mark_delivered(connection, delivered.id, external_id="1")

    permanent = _append(store, inventory_engine, event_key="event:permanent")
    with _write(inventory_engine) as connection:
        store.claim_due(connection, now=NOW, limit=1)
        store.mark_permanent(connection, permanent.id, error_code="invalid_payload")

    uncertain = _append(store, inventory_engine, event_key="event:uncertain")
    with _write(inventory_engine) as connection:
        store.claim_due(connection, now=NOW, limit=1)
        store.mark_uncertain(connection, uncertain.id, error_code="claim_expired")

    overdue_pending = _append(
        store,
        inventory_engine,
        event_key="event:overdue",
        next_attempt_at=PAST,
    )
    _append(
        store,
        inventory_engine,
        event_key="event:exact-pending",
        next_attempt_at=NOW,
    )
    _append(
        store,
        inventory_engine,
        event_key="event:future",
        next_attempt_at=FUTURE,
    )

    with inventory_engine.connect() as connection:
        counts = store.count_by_status(connection)
        attention_count = store.count_attention(connection, cutoff=NOW)
        limited = store.list_attention(connection, cutoff=NOW, limit=2)
        all_attention = store.list_attention(connection, cutoff=NOW, limit=20)

    assert counts == {
        "pending": 3,
        "sending": 2,
        "delivered": 1,
        "failed_permanent": 1,
        "uncertain": 1,
    }
    assert attention_count == 4
    assert [row.id for row in limited] == [stale_sending.id, permanent.id]
    assert [row.id for row in all_attention] == [
        stale_sending.id,
        permanent.id,
        uncertain.id,
        overdue_pending.id,
    ]
    assert exact_sending.id not in {row.id for row in all_attention}


@pytest.mark.parametrize(
    "method,kwargs",
    [
        ("count_attention", {"cutoff": "2026-01-02T03:04:05Z"}),
        ("count_attention", {"cutoff": "not-a-timestamp"}),
        ("list_attention", {"cutoff": "2026-01-02T03:04:05Z"}),
        ("list_attention", {"cutoff": NOW, "limit": 0}),
        ("list_attention", {"cutoff": NOW, "limit": True}),
    ],
)
def test_attention_queries_reject_invalid_arguments(
    inventory_engine, method, kwargs
):
    store = OutboxStore()

    with inventory_engine.connect() as connection:
        with pytest.raises(OutboxInputValidationError):
            getattr(store, method)(connection, **kwargs)
