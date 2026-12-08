import sqlite3

import pytest
from sqlalchemy import text
from sqlalchemy.engine import Connection

from security_agent.assessment import (
    AssessmentReadTransactionError,
    assessment_read_transaction,
)
from security_agent.db import create_sqlite_engine


def _database(tmp_path, *, journal_mode="DELETE"):
    database = tmp_path / "assessment-read-transaction.sqlite3"
    engine = create_sqlite_engine(database)
    with engine.connect() as connection:
        mode = connection.exec_driver_sql(
            "PRAGMA journal_mode={}".format(journal_mode)
        ).scalar_one()
        assert mode.casefold() == journal_mode.casefold()
        connection.exec_driver_sql("CREATE TABLE sample (value INTEGER NOT NULL)")
        connection.commit()
    return database, engine


def _set_short_busy_timeout(connection):
    connection.exec_driver_sql("PRAGMA busy_timeout=50")
    connection.commit()


def test_helper_opens_physical_read_transaction_and_rolls_back(tmp_path):
    database, engine = _database(tmp_path)
    try:
        with engine.connect() as connection:
            with assessment_read_transaction(connection) as active:
                assert active is connection
                assert connection.in_transaction()
                assert connection.connection.driver_connection.in_transaction is True
                assert connection.execute(
                    text("SELECT COUNT(*) FROM sample")
                ).scalar_one() == 0

            assert not connection.in_transaction()
            assert connection.connection.driver_connection.in_transaction is False
            assert connection.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        engine.dispose()


def test_body_exception_rolls_back_snapshot_and_keeps_connection_usable(tmp_path):
    _, engine = _database(tmp_path)
    try:
        with engine.connect() as connection:
            with pytest.raises(RuntimeError, match="evaluation failed"):
                with assessment_read_transaction(connection):
                    assert connection.execute(text("SELECT 1")).scalar_one() == 1
                    raise RuntimeError("evaluation failed")

            assert not connection.in_transaction()
            assert connection.connection.driver_connection.in_transaction is False
            assert connection.execute(text("SELECT 2")).scalar_one() == 2
    finally:
        engine.dispose()


def test_helper_rejects_existing_transaction_without_rolling_it_back(tmp_path):
    _, engine = _database(tmp_path)
    try:
        with engine.connect() as connection:
            transaction = connection.begin()
            with pytest.raises(AssessmentReadTransactionError, match="active transaction"):
                with assessment_read_transaction(connection):
                    pytest.fail("helper must reject an existing transaction")
            assert connection.in_transaction()
            assert transaction.is_active
            transaction.rollback()
    finally:
        engine.dispose()


def test_rollback_journal_writer_commit_waits_for_reader_rollback(tmp_path):
    database, reader_engine = _database(tmp_path)
    writer_engine = create_sqlite_engine(database)
    try:
        with reader_engine.connect() as reader, writer_engine.connect() as writer:
            _set_short_busy_timeout(reader)
            _set_short_busy_timeout(writer)
            with assessment_read_transaction(reader):
                initial = reader.execute(text("SELECT COUNT(*) FROM sample")).scalar_one()
                assert initial == 0

                writer.execute(text("INSERT INTO sample (value) VALUES (1)"))
                assert writer.connection.driver_connection.in_transaction is True
                with pytest.raises(sqlite3.OperationalError, match="locked"):
                    writer.connection.driver_connection.commit()

                assert reader.execute(
                    text("SELECT COUNT(*) FROM sample")
                ).scalar_one() == initial

            assert reader.connection.driver_connection.in_transaction is False
            writer.connection.driver_connection.commit()
            writer.commit()
            assert reader.execute(text("SELECT COUNT(*) FROM sample")).scalar_one() == 1
    finally:
        writer_engine.dispose()
        reader_engine.dispose()


def test_wal_writer_can_commit_while_reader_keeps_its_snapshot(tmp_path):
    database, reader_engine = _database(tmp_path, journal_mode="WAL")
    writer_engine = create_sqlite_engine(database)
    try:
        with reader_engine.connect() as reader, writer_engine.connect() as writer:
            _set_short_busy_timeout(reader)
            _set_short_busy_timeout(writer)
            with assessment_read_transaction(reader):
                initial = reader.execute(text("SELECT COUNT(*) FROM sample")).scalar_one()
                assert initial == 0

                writer.execute(text("INSERT INTO sample (value) VALUES (1)"))
                writer.commit()

                assert reader.execute(
                    text("SELECT COUNT(*) FROM sample")
                ).scalar_one() == initial

            assert reader.connection.driver_connection.in_transaction is False
            assert reader.execute(text("SELECT COUNT(*) FROM sample")).scalar_one() == 1
    finally:
        writer_engine.dispose()
        reader_engine.dispose()


def test_open_failure_rolls_back_started_transaction_and_connection_is_reusable(
    tmp_path, monkeypatch
):
    _, engine = _database(tmp_path)
    original_exec_driver_sql = Connection.exec_driver_sql

    def fail_explicit_begin(connection, statement, *args, **kwargs):
        if statement == "BEGIN":
            raise RuntimeError("simulated BEGIN failure")
        return original_exec_driver_sql(connection, statement, *args, **kwargs)

    monkeypatch.setattr(Connection, "exec_driver_sql", fail_explicit_begin)
    try:
        with engine.connect() as connection:
            with pytest.raises(AssessmentReadTransactionError, match="open"):
                with assessment_read_transaction(connection):
                    pytest.fail("the helper must not yield after BEGIN fails")

            assert not connection.in_transaction()
            assert connection.connection.driver_connection.in_transaction is False

            monkeypatch.setattr(Connection, "exec_driver_sql", original_exec_driver_sql)
            assert connection.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        engine.dispose()
