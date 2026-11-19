from pathlib import Path

import pytest


pytest.importorskip("sqlalchemy")

from security_agent.db import create_sqlite_engine


def test_engine_creation_does_not_create_database_file(tmp_path: Path):
    database_path = tmp_path / "agent.sqlite3"

    engine = create_sqlite_engine(database_path)
    try:
        assert not database_path.exists()
    finally:
        engine.dispose()


def test_connection_is_opened_only_when_explicitly_requested(tmp_path: Path):
    database_path = tmp_path / "agent.sqlite3"
    engine = create_sqlite_engine(database_path)

    try:
        assert not database_path.exists()
        with engine.connect() as connection:
            assert connection.exec_driver_sql("SELECT 1").scalar_one() == 1
        assert database_path.exists()
    finally:
        engine.dispose()


def test_in_memory_database_accepts_explicit_connection():
    engine = create_sqlite_engine(":memory:")

    try:
        with engine.connect() as connection:
            assert connection.exec_driver_sql("SELECT 1").scalar_one() == 1
    finally:
        engine.dispose()


def test_absolute_database_path_is_used(tmp_path: Path):
    database_path = (tmp_path / "absolute-agent.sqlite3").resolve()
    engine = create_sqlite_engine(str(database_path))

    try:
        assert engine.url.database == str(database_path)
        with engine.connect() as connection:
            assert connection.exec_driver_sql("SELECT 1").scalar_one() == 1
        assert database_path.exists()
    finally:
        engine.dispose()
