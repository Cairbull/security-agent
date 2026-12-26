from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest

from security_agent.assessment.dto import AssessmentData
from security_agent.assessment.status import AssessmentStatus
from security_agent.events.notification import generate_notification_event
from security_agent.notifications.dispatcher import (
    DispatchPolicy,
    NotificationDispatcher,
)
from security_agent.notifications.notifier import DeliveryOutcome, DeliveryResult
from security_agent.notifications.payload import notification_event_to_payload
from security_agent.outbox.store import OutboxStore
from security_agent.sync.clock import FakeClock


FINGERPRINT = "a" * 64
PAST = "2026-01-02T03:00:00.000000Z"
NOW = datetime(2026, 1, 2, 4, 0, 0, tzinfo=timezone.utc)


def _ts(value):
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _event(**changes):
    values = {
        "vulnerability_id": 10,
        "inventory_snapshot_id": 20,
        "status": AssessmentStatus.AFFECTED.value,
        "summary": "At least one component is affected.",
    }
    values.update(changes)
    assessment = AssessmentData(
        vulnerability_id=values["vulnerability_id"],
        inventory_snapshot_id=values["inventory_snapshot_id"],
        status=values["status"],
        policy_version="policy-v1",
        engine_version="engine-v1",
        engine_build_ref=None,
        decision_trace={},
        reason_code="component_affected",
        summary=values["summary"],
        supersedes_assessment_id=None,
        evaluated_at=datetime(2026, 2, 3, 4, 5, 6, 123456, tzinfo=timezone.utc),
    )
    event = generate_notification_event(
        assessment, input_fingerprint=FINGERPRINT, cve_id="CVE-2026-1234"
    )
    assert event is not None
    return event


def _payload(**changes):
    return notification_event_to_payload(_event(**changes))


@contextmanager
def _write(engine):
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


def _append(engine, *, payload=None, event_key="event:1", next_attempt_at=PAST):
    with _write(engine) as connection:
        return OutboxStore().append(
            connection,
            event_key=event_key,
            event_type="INFRASTRUCTURE_AFFECTED",
            channel="telegram",
            payload_json=_payload() if payload is None else payload,
            next_attempt_at=next_attempt_at,
            created_at=PAST,
        )


class _RecordingNotifier:
    def __init__(self, results):
        self._results = list(results)
        self.messages = []

    def deliver(self, message):
        self.messages.append(message)
        result = self._results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


class _NeverCalledNotifier:
    def __init__(self):
        self.calls = 0

    def deliver(self, message):
        self.calls += 1
        return DeliveryResult(DeliveryOutcome.DELIVERED, external_id="1")


def _dispatcher(engine, notifier, clock, *, policy=None):
    return NotificationDispatcher(
        engine,
        OutboxStore(),
        notifier,
        clock,
        policy=policy,
        jitter=lambda delay: 0.0,
    )


def _stored(engine, message_id):
    with engine.connect() as connection:
        return OutboxStore().get_by_id(connection, message_id)


def test_delivers_due_message_and_records_external_id(inventory_engine):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [DeliveryResult(DeliveryOutcome.DELIVERED, external_id="99")]
    )

    summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    assert summary.delivered == (message.id,)
    assert summary.retried == ()
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "delivered"
    assert stored.external_id == "99"
    assert stored.attempts == 1
    assert stored.delivered_at == _ts(NOW)
    assert "Assessment notification" in notifier.messages[0]


def test_delivered_message_is_never_delivered_again(inventory_engine):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [DeliveryResult(DeliveryOutcome.DELIVERED, external_id="99")]
    )
    dispatcher = _dispatcher(inventory_engine, notifier, clock)
    dispatcher.run_once()

    second = dispatcher.run_once()

    assert second.delivered == ()
    assert len(notifier.messages) == 1
    assert _stored(inventory_engine, message.id).attempts == 1


def test_only_due_messages_are_claimed(inventory_engine):
    due = _append(inventory_engine, event_key="event:due")
    _append(
        inventory_engine,
        event_key="event:future",
        next_attempt_at=_ts(NOW + timedelta(hours=1)),
    )
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [DeliveryResult(DeliveryOutcome.DELIVERED, external_id="1")]
    )

    summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    assert summary.delivered == (due.id,)
    assert _stored(inventory_engine, due.id).status == "delivered"


def test_batch_size_bounds_one_run(inventory_engine):
    for index in range(3):
        _append(inventory_engine, event_key="event:{}".format(index))
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [
            DeliveryResult(DeliveryOutcome.DELIVERED, external_id="1"),
            DeliveryResult(DeliveryOutcome.DELIVERED, external_id="2"),
        ]
    )

    summary = _dispatcher(
        inventory_engine,
        notifier,
        clock,
        policy=DispatchPolicy(batch_size=2),
    ).run_once()

    assert len(summary.delivered) == 2
    assert len(notifier.messages) == 2


def test_retryable_failure_uses_exponential_backoff(inventory_engine):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [
            DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server"),
            DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server"),
            DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server"),
        ]
    )
    dispatcher = _dispatcher(inventory_engine, notifier, clock)

    dispatcher.run_once()
    assert _stored(inventory_engine, message.id).next_attempt_at == _ts(
        NOW + timedelta(seconds=30)
    )

    clock.advance_wall(30)
    dispatcher.run_once()
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "pending"
    assert stored.next_attempt_at == _ts(NOW + timedelta(seconds=90))

    clock.advance_wall(60)
    dispatcher.run_once()
    stored = _stored(inventory_engine, message.id)
    assert stored.next_attempt_at == _ts(NOW + timedelta(seconds=210))
    assert stored.attempts == 3
    assert stored.last_error_code == "server"


def test_retry_is_not_claimed_before_it_is_due(inventory_engine):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server")]
    )
    dispatcher = _dispatcher(inventory_engine, notifier, clock)
    dispatcher.run_once()

    clock.advance_wall(1)
    summary = dispatcher.run_once()

    assert summary.delivered == ()
    assert summary.retried == ()
    assert len(notifier.messages) == 1
    assert _stored(inventory_engine, message.id).status == "pending"


def test_retry_after_hint_overrides_exponential_backoff(inventory_engine):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [
            DeliveryResult(
                DeliveryOutcome.RETRYABLE,
                error_code="rate_limited",
                retry_after_seconds=120,
            )
        ]
    )

    _dispatcher(inventory_engine, notifier, clock).run_once()

    stored = _stored(inventory_engine, message.id)
    assert stored.next_attempt_at == _ts(NOW + timedelta(seconds=120))


def test_exhausted_retries_are_parked_as_uncertain(inventory_engine):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [
            DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server"),
            DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server"),
        ]
    )
    dispatcher = _dispatcher(
        inventory_engine,
        notifier,
        clock,
        policy=DispatchPolicy(max_attempts=2),
    )

    dispatcher.run_once()
    clock.advance_wall(30)
    summary = dispatcher.run_once()

    assert summary.uncertain == (message.id,)
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "uncertain"
    assert stored.last_error_code == "retry_exhausted"
    assert stored.attempts == 2


def test_permanent_failure_is_not_retried(inventory_engine):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [
            DeliveryResult(
                DeliveryOutcome.PERMANENT, error_code="telegram_bad_request"
            )
        ]
    )
    dispatcher = _dispatcher(inventory_engine, notifier, clock)

    summary = dispatcher.run_once()
    second = dispatcher.run_once()

    assert summary.permanent == (message.id,)
    assert second.delivered == () and second.permanent == ()
    assert len(notifier.messages) == 1
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "failed_permanent"
    assert stored.last_error_code == "telegram_bad_request"


def test_uncertain_failure_is_not_retried(inventory_engine):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [
            DeliveryResult(
                DeliveryOutcome.UNCERTAIN, error_code="telegram_timeout_after_send"
            )
        ]
    )
    dispatcher = _dispatcher(inventory_engine, notifier, clock)

    summary = dispatcher.run_once()
    dispatcher.run_once()

    assert summary.uncertain == (message.id,)
    assert len(notifier.messages) == 1
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "uncertain"
    assert stored.last_error_code == "telegram_timeout_after_send"


def test_invalid_payload_is_permanent_without_calling_the_notifier(inventory_engine):
    message = _append(inventory_engine, payload={"unexpected": True})
    clock = FakeClock(NOW)
    notifier = _NeverCalledNotifier()

    summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    assert summary.permanent == (message.id,)
    assert notifier.calls == 0
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "failed_permanent"
    assert stored.last_error_code == "invalid_payload"


def test_oversized_payload_is_permanent_without_calling_the_notifier(
    inventory_engine,
):
    message = _append(inventory_engine, payload=_payload(summary="x" * 5000))
    clock = FakeClock(NOW)
    notifier = _NeverCalledNotifier()

    summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    assert summary.permanent == (message.id,)
    assert notifier.calls == 0
    assert _stored(inventory_engine, message.id).last_error_code == "message_too_long"


def test_unexpected_notifier_exception_is_uncertain(inventory_engine):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier([RuntimeError("secret transport failure")])

    summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    assert summary.uncertain == (message.id,)
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "uncertain"
    assert stored.last_error_code == "dispatch_unexpected_error"


def test_concurrent_state_change_is_skipped_not_overwritten(inventory_engine):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)

    class RacingNotifier:
        def deliver(self, text):
            with _write(inventory_engine) as connection:
                OutboxStore().mark_uncertain(
                    connection, message.id, error_code="concurrent_recovery"
                )
            return DeliveryResult(DeliveryOutcome.DELIVERED, external_id="1")

    summary = _dispatcher(inventory_engine, RacingNotifier(), clock).run_once()

    assert summary.skipped == (message.id,)
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "uncertain"
    assert stored.last_error_code == "concurrent_recovery"


def test_expired_sending_claim_is_parked_as_uncertain(inventory_engine):
    message = _append(inventory_engine)
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(connection, now=_ts(NOW), limit=10)
    clock = FakeClock(NOW + timedelta(seconds=901))
    notifier = _NeverCalledNotifier()

    summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    assert summary.recovered == (message.id,)
    assert notifier.calls == 0
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "uncertain"
    assert stored.last_error_code == "claim_expired"


def test_fresh_sending_claim_is_left_alone(inventory_engine):
    message = _append(inventory_engine)
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(connection, now=_ts(NOW), limit=10)
    clock = FakeClock(NOW + timedelta(seconds=899))
    notifier = _NeverCalledNotifier()

    summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    assert summary.recovered == ()
    assert notifier.calls == 0
    assert _stored(inventory_engine, message.id).status == "sending"


def test_recovered_message_can_only_be_retried_manually(inventory_engine):
    message = _append(inventory_engine)
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(connection, now=_ts(NOW), limit=10)
    clock = FakeClock(NOW + timedelta(seconds=901))
    notifier = _NeverCalledNotifier()
    _dispatcher(inventory_engine, notifier, clock).run_once()

    with _write(inventory_engine) as connection:
        OutboxStore().requeue(connection, message.id, next_attempt_at=_ts(NOW))
    summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    assert notifier.calls == 1
    assert summary.delivered == (message.id,)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"batch_size": 0},
        {"batch_size": True},
        {"max_attempts": 0},
        {"base_delay_seconds": 0},
        {"max_delay_seconds": 0},
        {"claim_timeout_seconds": 0},
        {"base_delay_seconds": 60, "max_delay_seconds": 30},
    ],
)
def test_dispatch_policy_rejects_invalid_bounds(kwargs):
    with pytest.raises(ValueError):
        DispatchPolicy(**kwargs)


def _warning_messages(caplog):
    return [
        record.getMessage()
        for record in caplog.records
        if record.levelname == "WARNING"
        and record.getMessage().startswith("Outbox message ")
    ]


def test_delivered_result_is_exposed_without_a_warning(
    inventory_engine, caplog
):
    message = _append(inventory_engine, payload=_payload(summary="SECRET-TEXT"))
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [DeliveryResult(DeliveryOutcome.DELIVERED, external_id="99")]
    )

    with caplog.at_level("DEBUG"):
        summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    assert len(summary.results) == 1
    result = summary.results[0]
    assert result.message_id == message.id
    assert result.result == "delivered"
    assert result.status == "delivered"
    assert result.attempts == 1
    assert result.error_code is None
    assert result.next_attempt_at is None
    assert result.external_id == "99"
    assert _warning_messages(caplog) == []


def test_retried_result_logs_one_safe_warning(inventory_engine, caplog):
    message = _append(inventory_engine, payload=_payload(summary="SECRET-TEXT"))
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server")]
    )

    with caplog.at_level("WARNING"):
        summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    result = summary.results[0]
    assert result.result == "retried"
    assert result.status == "pending"
    assert result.attempts == 1
    assert result.error_code == "server"
    assert result.next_attempt_at == _ts(NOW + timedelta(seconds=30))
    warnings = _warning_messages(caplog)
    assert len(warnings) == 1
    assert warnings[0] == (
        "Outbox message {} attempt 1 result=retried status=pending "
        "error_code=server next_attempt_at={}.".format(
            message.id, _ts(NOW + timedelta(seconds=30))
        )
    )
    assert "SECRET-TEXT" not in warnings[0]


def test_terminal_outcomes_log_one_warning_each(inventory_engine, caplog):
    permanent = _append(
        inventory_engine,
        event_key="event:permanent",
        payload=_payload(summary="SECRET-PERMANENT"),
    )
    invalid = _append(
        inventory_engine,
        event_key="event:invalid",
        payload={"unexpected": "SECRET-PAYLOAD"},
    )
    oversized = _append(
        inventory_engine,
        event_key="event:oversized",
        payload=_payload(summary="x" * 5000),
    )
    uncertain = _append(inventory_engine, event_key="event:uncertain")
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [
            DeliveryResult(
                DeliveryOutcome.PERMANENT, error_code="telegram_bad_request"
            ),
            DeliveryResult(
                DeliveryOutcome.UNCERTAIN, error_code="telegram_timeout_after_send"
            ),
        ]
    )

    with caplog.at_level("WARNING"):
        summary = _dispatcher(
            inventory_engine,
            notifier,
            clock,
            policy=DispatchPolicy(batch_size=10),
        ).run_once()

    results = {item.message_id: item for item in summary.results}
    assert results[permanent.id].result == "failed_permanent"
    assert results[permanent.id].status == "failed_permanent"
    assert results[permanent.id].error_code == "telegram_bad_request"
    assert results[permanent.id].next_attempt_at is None
    assert results[invalid.id].result == "failed_permanent"
    assert results[invalid.id].error_code == "invalid_payload"
    assert results[oversized.id].result == "failed_permanent"
    assert results[oversized.id].error_code == "message_too_long"
    assert results[uncertain.id].result == "uncertain"
    assert results[uncertain.id].status == "uncertain"
    assert results[uncertain.id].error_code == "telegram_timeout_after_send"

    warnings = _warning_messages(caplog)
    assert len(warnings) == 4
    assert len({warning.split(" ", 3)[2] for warning in warnings}) == 4
    joined = "\n".join(warnings)
    assert "error_code=invalid_payload" in joined
    assert "error_code=message_too_long" in joined
    assert "SECRET-PERMANENT" not in joined
    assert "SECRET-PAYLOAD" not in joined
    assert "x" * 20 not in joined


def test_unexpected_exception_warning_hides_exception_text(
    inventory_engine, caplog
):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [RuntimeError("secret transport failure http://token")]
    )

    with caplog.at_level("WARNING"):
        summary = _dispatcher(inventory_engine, notifier, clock).run_once()

    result = summary.results[0]
    assert result.result == "uncertain"
    assert result.status == "uncertain"
    assert result.error_code == "dispatch_unexpected_error"
    warnings = _warning_messages(caplog)
    assert len(warnings) == 1
    assert "error_code=dispatch_unexpected_error" in warnings[0]
    assert "secret transport failure" not in warnings[0]
    assert "http://token" not in warnings[0]


def test_retry_exhaustion_logs_uncertain_with_retry_exhausted(
    inventory_engine, caplog
):
    message = _append(inventory_engine)
    clock = FakeClock(NOW)
    notifier = _RecordingNotifier(
        [
            DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server"),
            DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server"),
        ]
    )
    dispatcher = _dispatcher(
        inventory_engine,
        notifier,
        clock,
        policy=DispatchPolicy(max_attempts=2),
    )
    with caplog.at_level("WARNING"):
        dispatcher.run_once()
    caplog.clear()
    clock.advance_wall(30)

    with caplog.at_level("WARNING"):
        summary = dispatcher.run_once()

    result = summary.results[0]
    assert result.message_id == message.id
    assert result.result == "uncertain"
    assert result.status == "uncertain"
    assert result.attempts == 2
    assert result.error_code == "retry_exhausted"
    assert result.next_attempt_at is None
    warnings = _warning_messages(caplog)
    assert len(warnings) == 1
    assert (
        "Outbox message {} attempt 2 result=uncertain status=uncertain "
        "error_code=retry_exhausted next_attempt_at=-.".format(message.id)
    ) == warnings[0]


def test_skipped_state_change_logs_one_safe_warning(inventory_engine, caplog):
    message = _append(inventory_engine)

    class RacingNotifier:
        def deliver(self, text):
            with _write(inventory_engine) as connection:
                OutboxStore().mark_uncertain(
                    connection, message.id, error_code="concurrent_recovery"
                )
            return DeliveryResult(DeliveryOutcome.DELIVERED, external_id="1")

    with caplog.at_level("WARNING"):
        summary = _dispatcher(
            inventory_engine, RacingNotifier(), FakeClock(NOW)
        ).run_once()

    result = summary.results[0]
    assert result.message_id == message.id
    assert result.result == "skipped"
    assert result.status == "uncertain"
    assert result.error_code == "state_changed"
    assert result.next_attempt_at is None
    warnings = _warning_messages(caplog)
    assert len(warnings) == 1
    assert (
        "Outbox message {} attempt 1 result=skipped status=uncertain "
        "error_code=state_changed next_attempt_at=-.".format(message.id)
    ) == warnings[0]


def test_recovered_claim_logs_one_safe_warning(inventory_engine, caplog):
    message = _append(inventory_engine)
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(connection, now=_ts(NOW), limit=10)
    clock = FakeClock(NOW + timedelta(seconds=901))

    with caplog.at_level("WARNING"):
        summary = _dispatcher(
            inventory_engine, _NeverCalledNotifier(), clock
        ).run_once()

    result = summary.results[0]
    assert result.message_id == message.id
    assert result.result == "recovered"
    assert result.status == "uncertain"
    assert result.error_code == "claim_expired"
    assert result.next_attempt_at is None
    warnings = _warning_messages(caplog)
    assert len(warnings) == 1
    assert (
        "Outbox message {} attempt 1 result=recovered status=uncertain "
        "error_code=claim_expired next_attempt_at=-.".format(message.id)
    ) == warnings[0]
