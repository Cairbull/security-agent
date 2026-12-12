from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from security_agent.db import create_sqlite_engine


PROJECT_ROOT = Path(__file__).parents[2]
PREVIOUS_REVISION = "0013_assessment_and_evidence"
NEW_REVISION = "0014_outbox"
NOW = "2026-01-02T03:04:05.123456Z"


def _config(database_path):
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location", str(PROJECT_ROOT / "src" / "security_agent" / "migrations")
    )
    config.attributes["database_path"] = str(database_path.resolve())
    return config


def _upgrade(database_path, revision="head"):
    command.upgrade(_config(database_path), revision)


def _downgrade(database_path, revision=PREVIOUS_REVISION):
    command.downgrade(_config(database_path), revision)


def _insert(connection, **overrides):
    values = {
        "event_key": "vulnerability:1:first_seen",
        "event_type": "NEW_VULNERABILITY",
        "channel": "telegram",
        "priority": 0,
        "payload_json": '{"vulnerability_id": 1}',
        "status": "pending",
        "attempts": 0,
        "next_attempt_at": NOW,
        "claimed_at": None,
        "delivered_at": None,
        "created_at": NOW,
    }
    values.update(overrides)
    connection.execute(
        text(
            "INSERT INTO outbox_message "
            "(event_key, event_type, channel, priority, payload_json, status, "
            "attempts, next_attempt_at, claimed_at, delivered_at, created_at) VALUES "
            "(:event_key, :event_type, :channel, :priority, :payload_json, :status, "
            ":attempts, :next_attempt_at, :claimed_at, :delivered_at, :created_at)"
        ),
        values,
    )


def test_upgrade_creates_outbox_table_with_due_index(tmp_path):
    database_path = tmp_path / "outbox.sqlite3"
    _upgrade(database_path)

    engine = create_sqlite_engine(database_path)
    try:
        inspector = inspect(engine)
        assert "outbox_message" in inspector.get_table_names()
        assert {column["name"] for column in inspector.get_columns("outbox_message")} == {
            "id",
            "event_key",
            "event_type",
            "channel",
            "priority",
            "payload_json",
            "status",
            "attempts",
            "next_attempt_at",
            "claimed_at",
            "last_error_code",
            "delivered_at",
            "external_id",
            "created_at",
        }
        index = next(
            index
            for index in inspector.get_indexes("outbox_message")
            if index["name"] == "ix_outbox_message_due"
        )
        assert index["column_names"] == ["status", "next_attempt_at", "id"]
    finally:
        engine.dispose()


def test_valid_message_is_stored(tmp_path):
    database_path = tmp_path / "outbox.sqlite3"
    _upgrade(database_path)

    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            _insert(connection)
            row = connection.execute(
                text(
                    "SELECT status, attempts, channel, payload_json "
                    "FROM outbox_message"
                )
            ).one()
        assert row.status == "pending"
        assert row.attempts == 0
        assert row.channel == "telegram"
        assert row.payload_json == '{"vulnerability_id": 1}'
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "overrides",
    [
        {"status": "queued"},
        {"attempts": -1},
        {"event_key": ""},
        {"event_key": "   "},
        {"event_type": ""},
        {"channel": ""},
        {"channel": "   "},
        {"created_at": "2026-01-02T03:04:05Z"},
        {"next_attempt_at": "not-a-timestamp"},
        {"claimed_at": "2026-01-02 03:04:05"},
        {"delivered_at": "2026-01-02T03:04:05.123456+00:00"},
    ],
)
def test_invalid_message_is_rejected(tmp_path, overrides):
    database_path = tmp_path / "outbox.sqlite3"
    _upgrade(database_path)

    engine = create_sqlite_engine(database_path)
    try:
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                _insert(connection, **overrides)
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM outbox_message")
                ).scalar_one()
                == 0
            )
    finally:
        engine.dispose()


def test_event_key_channel_pair_is_unique_but_key_alone_is_not(tmp_path):
    database_path = tmp_path / "outbox.sqlite3"
    _upgrade(database_path)

    engine = create_sqlite_engine(database_path)
    try:
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                _insert(connection)
                _insert(connection)
    finally:
        engine.dispose()

    try:
        with engine.begin() as connection:
            _insert(connection, channel="telegram")
            _insert(connection, channel="email")
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM outbox_message")
                ).scalar_one()
                == 2
            )
    finally:
        engine.dispose()


def test_downgrade_removes_outbox_table(tmp_path):
    database_path = tmp_path / "outbox.sqlite3"
    _upgrade(database_path)
    _downgrade(database_path)

    engine = create_sqlite_engine(database_path)
    try:
        assert "outbox_message" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()

    _upgrade(database_path)
    engine = create_sqlite_engine(database_path)
    try:
        assert "outbox_message" in inspect(engine).get_table_names()
    finally:
        engine.dispose()


def test_downgrade_refuses_to_drop_stored_messages(tmp_path):
    database_path = tmp_path / "outbox.sqlite3"
    _upgrade(database_path)

    engine = create_sqlite_engine(database_path)
    try:
        with engine.begin() as connection:
            _insert(connection)
    finally:
        engine.dispose()

    with pytest.raises(RuntimeError, match="outbox messages exist"):
        _downgrade(database_path)

    engine = create_sqlite_engine(database_path)
    try:
        assert "outbox_message" in inspect(engine).get_table_names()
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM outbox_message")
                ).scalar_one()
                == 1
            )
    finally:
        engine.dispose()
