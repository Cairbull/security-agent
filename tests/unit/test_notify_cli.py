from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest

from security_agent.assessment.dto import AssessmentData
from security_agent.assessment.status import AssessmentStatus
from security_agent import cli
from security_agent.cli import main
from security_agent.events.notification import generate_notification_event
from security_agent.inventory.models import utc_timestamp
from security_agent.notifications.notifier import DeliveryOutcome, DeliveryResult
from security_agent.notifications.payload import notification_event_to_payload
from security_agent.outbox.store import OutboxStore


TOKEN = "123456:cli-secret-token"
CHAT_ID = "42"
FINGERPRINT = "a" * 64


def _payload(**changes):
    values = {
        "summary": "At least one component is affected.",
        "cve_id": "CVE-2026-1234",
    }
    values.update(changes)
    assessment = AssessmentData(
        vulnerability_id=10,
        inventory_snapshot_id=20,
        status=AssessmentStatus.AFFECTED.value,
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
        assessment,
        input_fingerprint=FINGERPRINT,
        cve_id=values["cve_id"],
        source="nvd",
        inventory_snapshot_at="2026-01-02T03:04:05.000000Z",
    )
    assert event is not None
    return notification_event_to_payload(event)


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


def _append(engine, *, payload=None, event_key="event:1", next_attempt_at=None):
    timestamp = utc_timestamp()
    with _write(engine) as connection:
        return OutboxStore().append(
            connection,
            event_key=event_key,
            event_type="INFRASTRUCTURE_AFFECTED",
            channel="telegram",
            payload_json=_payload() if payload is None else payload,
            next_attempt_at=next_attempt_at or timestamp,
            created_at=timestamp,
        )


def _stored(engine, message_id):
    with engine.connect() as connection:
        return OutboxStore().get_by_id(connection, message_id)


def _configure_db(monkeypatch, database_path):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(database_path))
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)


class _FakeTelegramNotifier:
    instances = []

    def __init__(self, client, *, bot_token, chat_id):
        self.client = client
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.messages = []
        self.__class__.instances.append(self)

    def deliver(self, message):
        self.messages.append(message)
        return DeliveryResult(DeliveryOutcome.DELIVERED, external_id="99")


@pytest.fixture
def fake_telegram(monkeypatch):
    import security_agent.notifications.telegram as telegram_module

    _FakeTelegramNotifier.instances = []
    monkeypatch.setattr(
        telegram_module, "TelegramNotifier", _FakeTelegramNotifier
    )
    return _FakeTelegramNotifier


def test_notify_nested_command_is_required():
    with pytest.raises(SystemExit) as exc_info:
        main(["notify"])

    assert exc_info.value.code == 2


def test_notify_rejects_invalid_limit():
    with pytest.raises(SystemExit) as exc_info:
        main(["notify", "run", "--limit", "0"])

    assert exc_info.value.code == 2


def test_notify_reports_a_missing_database(monkeypatch, tmp_path, capsys):
    _configure_db(monkeypatch, tmp_path / "missing.sqlite3")

    result = main(["notify", "list"])

    captured = capsys.readouterr()
    assert result == 2
    assert "not initialized" in captured.err


def test_notify_list_reports_an_empty_outbox(
    monkeypatch, inventory_database, capsys
):
    _configure_db(monkeypatch, inventory_database)

    result = main(["notify", "list"])

    assert result == 0
    assert "No Outbox messages." in capsys.readouterr().out


def test_notify_list_shows_messages_newest_first(
    monkeypatch, inventory_database, inventory_engine, capsys
):
    _configure_db(monkeypatch, inventory_database)
    first = _append(inventory_engine, event_key="event:1")
    second = _append(inventory_engine, event_key="event:2")

    result = main(["notify", "list"])

    output = capsys.readouterr().out
    assert result == 0
    assert output.index("#{}".format(second.id)) < output.index(
        "#{}".format(first.id)
    )
    assert "pending" in output
    assert "INFRASTRUCTURE_AFFECTED" in output
    assert "attempts=0" in output


def test_notify_list_filters_by_status(
    monkeypatch, inventory_database, inventory_engine, capsys
):
    _configure_db(monkeypatch, inventory_database)
    sending = _append(inventory_engine, event_key="event:sending")
    pending = _append(inventory_engine, event_key="event:pending")
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(connection, now=utc_timestamp(), limit=1)

    main(["notify", "list", "--status", "sending"])

    output = capsys.readouterr().out
    assert "#{}".format(sending.id) in output
    assert "#{}".format(pending.id) not in output


def test_notify_show_prints_state_and_formatted_text(
    monkeypatch, inventory_database, inventory_engine, capsys
):
    _configure_db(monkeypatch, inventory_database)
    message = _append(inventory_engine)

    result = main(["notify", "show", str(message.id)])

    output = capsys.readouterr().out
    assert result == 0
    assert "Outbox message #{}".format(message.id) in output
    assert "Status: pending" in output
    assert "Assessment notification" in output
    assert "CVE: CVE-2026-1234" in output


def test_notify_show_reports_an_unknown_message(
    monkeypatch, inventory_database, capsys
):
    _configure_db(monkeypatch, inventory_database)

    result = main(["notify", "show", "9999"])

    captured = capsys.readouterr()
    assert result == 1
    assert "not found" in captured.err


def test_notify_show_reports_an_unreadable_payload(
    monkeypatch, inventory_database, inventory_engine, capsys
):
    _configure_db(monkeypatch, inventory_database)
    message = _append(inventory_engine, payload={"unexpected": True})

    result = main(["notify", "show", str(message.id)])

    output = capsys.readouterr().out
    assert result == 0
    assert "Message text unavailable: invalid_payload" in output


def test_notify_retry_requeues_an_uncertain_message(
    monkeypatch, inventory_database, inventory_engine, capsys
):
    _configure_db(monkeypatch, inventory_database)
    message = _append(inventory_engine)
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(connection, now=utc_timestamp(), limit=1)
        OutboxStore().mark_uncertain(connection, message.id, error_code="unknown")

    result = main(["notify", "retry", str(message.id)])

    assert result == 0
    assert _stored(inventory_engine, message.id).status == "pending"
    assert "requeued" in capsys.readouterr().out


def test_notify_retry_rejects_a_pending_message(
    monkeypatch, inventory_database, inventory_engine, capsys
):
    _configure_db(monkeypatch, inventory_database)
    message = _append(inventory_engine)

    result = main(["notify", "retry", str(message.id)])

    captured = capsys.readouterr()
    assert result == 1
    assert "cannot be requeued" in captured.err
    assert _stored(inventory_engine, message.id).status == "pending"


def test_notify_retry_reports_an_unknown_message(
    monkeypatch, inventory_database, capsys
):
    _configure_db(monkeypatch, inventory_database)

    result = main(["notify", "retry", "9999"])

    assert result == 1
    assert "cannot be requeued" in capsys.readouterr().err


def test_dry_run_formats_due_messages_without_mutating_the_outbox(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    message = _append(inventory_engine)

    result = main(["notify", "run", "--dry-run"])

    output = capsys.readouterr().out
    assert result == 0
    assert "Due Outbox messages: 1" in output
    assert "Assessment notification" in output
    assert "CVE: CVE-2026-1234" in output
    assert fake_telegram.instances == []
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "pending"
    assert stored.attempts == 0
    assert stored.claimed_at is None


def test_dry_run_reports_an_unreadable_payload_without_mutating_state(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    message = _append(inventory_engine, payload={"unexpected": True})

    result = main(["notify", "run", "--dry-run"])

    output = capsys.readouterr().out
    assert result == 0
    assert "Message text unavailable: invalid_payload" in output
    assert fake_telegram.instances == []
    assert _stored(inventory_engine, message.id).status == "pending"


def test_dry_run_respects_limit(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    for index in range(3):
        _append(inventory_engine, event_key="event:{}".format(index))

    main(["notify", "run", "--dry-run", "--limit", "2"])

    assert "Due Outbox messages: 2" in capsys.readouterr().out


def test_run_without_telegram_settings_does_nothing(
    monkeypatch, inventory_database, inventory_engine, capsys
):
    _configure_db(monkeypatch, inventory_database)
    message = _append(inventory_engine)

    result = main(["notify", "run"])

    captured = capsys.readouterr()
    assert result == 2
    assert "not configured" in captured.err
    assert TOKEN not in captured.out + captured.err
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "pending"
    assert stored.attempts == 0


def test_run_delivers_due_messages_and_hides_the_token(
    monkeypatch,
    inventory_database,
    inventory_engine,
    fake_telegram,
    capsys,
):
    _configure_db(monkeypatch, inventory_database)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", CHAT_ID)
    message = _append(inventory_engine)

    result = main(["notify", "run"])

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert result == 0
    assert "delivered: 1" in output
    assert TOKEN not in output
    assert len(fake_telegram.instances) == 1
    notifier = fake_telegram.instances[0]
    assert notifier.bot_token == TOKEN
    assert notifier.chat_id == CHAT_ID
    assert "Assessment notification" in notifier.messages[0]
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "delivered"
    assert stored.external_id == "99"
    assert stored.attempts == 1
    assert (
        "#{} result=delivered status=delivered attempts=1 error_code=- "
        "next_attempt_at=- external_id=99".format(message.id)
    ) in output


def test_run_records_a_retryable_failure(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", CHAT_ID)
    message = _append(inventory_engine)

    def retryable_deliver(self, text):
        return DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server")

    monkeypatch.setattr(
        _FakeTelegramNotifier, "deliver", retryable_deliver
    )

    result = main(["notify", "run"])

    output = capsys.readouterr().out
    assert result == 0
    assert "retried: 1" in output
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "pending"
    assert stored.last_error_code == "server"
    assert stored.next_attempt_at > stored.created_at
    assert (
        "#{} result=retried status=pending attempts=1 error_code=server "
        "next_attempt_at={} external_id=-".format(
            message.id, stored.next_attempt_at
        )
    ) in output


def _timestamp_ago(seconds):
    moment = datetime.now(timezone.utc) - timedelta(seconds=seconds)
    return moment.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _timestamp_ahead(seconds):
    moment = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    return moment.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _mark_terminal(engine, message_id, status, error_code):
    with _write(engine) as connection:
        store = OutboxStore()
        store.claim_due(connection, now=utc_timestamp(), limit=1)
        if status == "failed_permanent":
            store.mark_permanent(
                connection, message_id, error_code=error_code
            )
        else:
            store.mark_uncertain(connection, message_id, error_code=error_code)


def _outbox_rows(engine):
    with engine.connect() as connection:
        return [
            tuple(row)
            for row in connection.exec_driver_sql(
                "SELECT id, status, attempts, last_error_code, "
                "next_attempt_at, claimed_at, delivered_at, external_id "
                "FROM outbox_message ORDER BY id"
            ).all()
        ]


def _attention_lines(output):
    return [
        line
        for line in output.splitlines()
        if line.startswith("#")
    ]


def test_run_permanent_failure_exits_one_with_result_line(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", CHAT_ID)
    message = _append(inventory_engine)

    def permanent_deliver(self, text):
        return DeliveryResult(
            DeliveryOutcome.PERMANENT, error_code="telegram_bad_request"
        )

    monkeypatch.setattr(_FakeTelegramNotifier, "deliver", permanent_deliver)

    result = main(["notify", "run"])

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert result == 1
    assert (
        "#{} result=failed_permanent status=failed_permanent attempts=1 "
        "error_code=telegram_bad_request next_attempt_at=- external_id=-".format(
            message.id
        )
    ) in output
    assert "permanent: 1" in output
    assert TOKEN not in output
    assert _stored(inventory_engine, message.id).status == "failed_permanent"


def test_run_invalid_payload_exits_one(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", CHAT_ID)
    message = _append(inventory_engine, payload={"unexpected": True})

    result = main(["notify", "run"])

    output = capsys.readouterr().out
    assert result == 1
    assert (
        "#{} result=failed_permanent status=failed_permanent attempts=1 "
        "error_code=invalid_payload next_attempt_at=- external_id=-".format(
            message.id
        )
    ) in output
    assert fake_telegram.instances[0].messages == []


def test_run_uncertain_outcome_exits_one(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", CHAT_ID)
    message = _append(inventory_engine)

    def uncertain_deliver(self, text):
        return DeliveryResult(
            DeliveryOutcome.UNCERTAIN, error_code="telegram_timeout_after_send"
        )

    monkeypatch.setattr(_FakeTelegramNotifier, "deliver", uncertain_deliver)

    result = main(["notify", "run"])

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert result == 1
    assert (
        "#{} result=uncertain status=uncertain attempts=1 "
        "error_code=telegram_timeout_after_send next_attempt_at=- "
        "external_id=-".format(message.id)
    ) in output
    assert "uncertain: 1" in output
    assert TOKEN not in output


def test_run_retry_exhaustion_exits_one(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", CHAT_ID)
    message = _append(inventory_engine)
    with _write(inventory_engine) as connection:
        connection.exec_driver_sql(
            "UPDATE outbox_message SET attempts = 4 WHERE id = ?",
            (message.id,),
        )

    def retryable_deliver(self, text):
        return DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server")

    monkeypatch.setattr(_FakeTelegramNotifier, "deliver", retryable_deliver)

    result = main(["notify", "run"])

    output = capsys.readouterr().out
    assert result == 1
    assert (
        "#{} result=uncertain status=uncertain attempts=5 "
        "error_code=retry_exhausted next_attempt_at=- external_id=-".format(
            message.id
        )
    ) in output
    assert "uncertain: 1" in output
    assert _stored(inventory_engine, message.id).last_error_code == "retry_exhausted"


def test_run_retried_only_batch_exits_zero(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", CHAT_ID)
    first = _append(inventory_engine, event_key="event:1")
    second = _append(inventory_engine, event_key="event:2")
    calls = []

    def retryable_deliver(self, text):
        calls.append(text)
        return DeliveryResult(DeliveryOutcome.RETRYABLE, error_code="server")

    monkeypatch.setattr(_FakeTelegramNotifier, "deliver", retryable_deliver)

    result = main(["notify", "run"])

    output = capsys.readouterr().out
    assert result == 0
    assert "retried: 2" in output
    assert len(calls) == 2
    assert "result=retried status=pending" in output
    assert "#{} ".format(first.id) in output
    assert "#{} ".format(second.id) in output


def test_run_recovered_stale_claim_exits_one(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", CHAT_ID)
    stale_claim = _timestamp_ago(1000)
    message = _append(
        inventory_engine, next_attempt_at=stale_claim
    )
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(connection, now=stale_claim, limit=1)

    result = main(["notify", "run"])

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert result == 1
    assert (
        "#{} result=recovered status=uncertain attempts=1 "
        "error_code=claim_expired next_attempt_at=- external_id=-".format(
            message.id
        )
    ) in output
    assert "Recovered: 1" in output
    assert fake_telegram.instances[0].messages == []
    assert TOKEN not in output


def test_health_reports_empty_outbox_as_healthy(
    monkeypatch, inventory_database, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)

    result = main(["notify", "health"])

    output = capsys.readouterr().out
    assert result == 0
    assert "Outbox health: healthy" in output
    threshold = [
        line for line in output.splitlines() if line.startswith("Threshold: ")
    ]
    assert len(threshold) == 1
    assert threshold[0].startswith("Threshold: overdue_seconds=900 cutoff=")
    assert threshold[0].endswith("Z")
    assert (
        "Counts: pending=0 sending=0 delivered=0 "
        "failed_permanent=0 uncertain=0"
    ) in output
    assert "Attention: 0" in output
    assert _attention_lines(output) == []
    assert fake_telegram.instances == []


def test_health_counts_healthy_states_without_writes(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    delivered = _append(inventory_engine, event_key="event:delivered")
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(connection, now=utc_timestamp(), limit=10)
        OutboxStore().mark_delivered(
            connection, delivered.id, external_id="7"
        )
    pending = _append(
        inventory_engine,
        event_key="event:pending",
        next_attempt_at=_timestamp_ahead(3600),
    )
    sending = _append(inventory_engine, event_key="event:sending")
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(
            connection, now=utc_timestamp(), limit=10
        )

    before = _outbox_rows(inventory_engine)
    result = main(["notify", "health"])
    output = capsys.readouterr().out

    assert result == 0
    assert "Outbox health: healthy" in output
    assert (
        "Counts: pending=1 sending=1 delivered=1 "
        "failed_permanent=0 uncertain=0"
    ) in output
    assert "Attention: 0" in output
    assert _attention_lines(output) == []
    assert _outbox_rows(inventory_engine) == before
    assert fake_telegram.instances == []
    assert _stored(inventory_engine, pending.id).status == "pending"
    assert _stored(inventory_engine, sending.id).status == "sending"


def test_health_reports_terminal_rows_with_limit_and_attention_count(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    first = _append(inventory_engine, event_key="event:1")
    _mark_terminal(
        inventory_engine, first.id, "failed_permanent", "invalid_payload"
    )
    second = _append(inventory_engine, event_key="event:2")
    _mark_terminal(
        inventory_engine, second.id, "uncertain", "telegram_timeout_after_send"
    )
    third = _append(inventory_engine, event_key="event:3")
    _mark_terminal(inventory_engine, third.id, "uncertain", "claim_expired")
    before = _outbox_rows(inventory_engine)

    result = main(["notify", "health", "--limit", "1"])
    output = capsys.readouterr().out

    assert result == 1
    assert "Outbox health: attention" in output
    assert (
        "Counts: pending=0 sending=0 delivered=0 "
        "failed_permanent=1 uncertain=2"
    ) in output
    assert "Attention: 3" in output
    lines = _attention_lines(output)
    assert len(lines) == 1
    assert "#{} ".format(first.id) in lines[0]
    assert "status=failed_permanent" in lines[0]
    assert "error=invalid_payload" in lines[0]
    assert "reason=terminal" in lines[0]

    result = main(["notify", "health", "--limit", "20"])
    output = capsys.readouterr().out
    assert result == 1
    lines = _attention_lines(output)
    assert len(lines) == 3
    assert [line.split(" ", 1)[0] for line in lines] == [
        "#{}".format(first.id),
        "#{}".format(second.id),
        "#{}".format(third.id),
    ]
    assert all("reason=terminal" in line for line in lines)
    assert "error=telegram_timeout_after_send" in lines[1]
    assert "error=claim_expired" in lines[2]
    assert _outbox_rows(inventory_engine) == before
    assert fake_telegram.instances == []


def test_health_reports_overdue_pending_and_stale_sending(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    stale_time = _timestamp_ago(1000)
    stale_sending = _append(
        inventory_engine,
        event_key="event:stale-sending",
        next_attempt_at=stale_time,
    )
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(connection, now=stale_time, limit=1)
    fresh_sending = _append(
        inventory_engine,
        event_key="event:fresh-sending",
        next_attempt_at=_timestamp_ago(10),
    )
    with _write(inventory_engine) as connection:
        OutboxStore().claim_due(connection, now=utc_timestamp(), limit=1)
    fresh_pending = _append(
        inventory_engine,
        event_key="event:fresh-pending",
        next_attempt_at=_timestamp_ago(60),
    )
    overdue_pending = _append(
        inventory_engine,
        event_key="event:overdue-pending",
        next_attempt_at=_timestamp_ago(1000),
    )

    result = main(["notify", "health"])
    output = capsys.readouterr().out

    assert result == 1
    assert "Outbox health: attention" in output
    assert "Attention: 2" in output
    lines = _attention_lines(output)
    assert len(lines) == 2
    assert "#{} ".format(stale_sending.id) in lines[0]
    assert "status=sending" in lines[0]
    assert "claimed={}".format(
        _stored(inventory_engine, stale_sending.id).claimed_at
    ) in lines[0]
    assert "reason=stale_sending" in lines[0]
    assert "#{} ".format(overdue_pending.id) in lines[1]
    assert "status=pending" in lines[1]
    assert "reason=overdue_pending" in lines[1]
    attention_ids = {line.split(" ", 1)[0] for line in lines}
    assert "#{}".format(fresh_pending.id) not in attention_ids
    assert "#{}".format(fresh_sending.id) not in attention_ids


def test_health_overdue_threshold_is_configurable(
    monkeypatch, inventory_database, inventory_engine, fake_telegram, capsys
):
    _configure_db(monkeypatch, inventory_database)
    message = _append(
        inventory_engine,
        next_attempt_at=_timestamp_ago(60),
    )

    result = main(["notify", "health"])
    output = capsys.readouterr().out
    assert result == 0
    assert "Outbox health: healthy" in output
    assert "Attention: 0" in output
    assert "#{} ".format(message.id) not in output

    result = main(["notify", "health", "--overdue-seconds", "30"])
    output = capsys.readouterr().out
    assert result == 1
    assert "Threshold: overdue_seconds=30 cutoff=" in output
    assert "Outbox health: attention" in output
    assert "Attention: 1" in output
    line = _attention_lines(output)[0]
    assert "#{} ".format(message.id) in line
    assert "reason=overdue_pending" in line


@pytest.mark.parametrize(
    "argv",
    [
        ["notify", "health", "--overdue-seconds", "-1"],
        ["notify", "health", "--limit", "0"],
    ],
)
def test_health_rejects_invalid_options(argv):
    with pytest.raises(SystemExit) as exc_info:
        main(argv)

    assert exc_info.value.code == 2


def test_health_reports_missing_database_and_invalid_configuration(
    monkeypatch, tmp_path, capsys
):
    _configure_db(monkeypatch, tmp_path / "missing.sqlite3")

    result = main(["notify", "health"])
    captured = capsys.readouterr()
    assert result == 2
    assert "not initialized" in captured.err

    monkeypatch.setenv("SECURITY_AGENT_LOG_LEVEL", "not-a-level")
    result = main(["notify", "health"])
    captured = capsys.readouterr()
    assert result == 2
    assert "Invalid application configuration" in captured.err


def test_health_reports_database_query_failure_as_exit_two(
    monkeypatch, tmp_path, capsys
):
    database = tmp_path / "empty.sqlite3"
    database.write_bytes(b"")
    _configure_db(monkeypatch, database)

    result = main(["notify", "health"])

    captured = capsys.readouterr()
    assert result == 2
    assert "Notification database operation failed" in captured.err


def test_notify_commands_configure_http_safe_logging(
    monkeypatch, inventory_database, capsys
):
    _configure_db(monkeypatch, inventory_database)
    monkeypatch.setenv("SECURITY_AGENT_LOG_LEVEL", "DEBUG")
    configured = []
    monkeypatch.setattr(cli, "configure_notify_logging", configured.append)

    result = main(["notify", "health"])

    assert result == 0
    assert configured == ["DEBUG"]
    capsys.readouterr()
