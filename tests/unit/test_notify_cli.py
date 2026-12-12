from contextlib import contextmanager
from datetime import datetime, timezone

import pytest

from security_agent.assessment.dto import AssessmentData
from security_agent.assessment.status import AssessmentStatus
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

    assert result == 0
    assert "retried: 1" in capsys.readouterr().out
    stored = _stored(inventory_engine, message.id)
    assert stored.status == "pending"
    assert stored.last_error_code == "server"
    assert stored.next_attempt_at > stored.created_at
