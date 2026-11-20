"""Explicit SQLite engine creation; importing this module has no DB effects."""

from pathlib import Path
from typing import Union

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine, URL


def _enable_foreign_keys(connection, _connection_record) -> None:
    cursor = connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


def configure_sqlite_foreign_keys(engine: Engine) -> None:
    """Enable SQLite foreign-key checks on every DBAPI connection."""
    event.listen(engine, "connect", _enable_foreign_keys)


def create_sqlite_engine(database_path: Union[str, Path]) -> Engine:
    """Create an engine without connecting, creating a file, or running DDL.

    Callers explicitly open connections when needed. Parent directories are not
    created implicitly; deployment/setup code must provision them deliberately.
    """
    path = str(database_path)
    if path != ":memory:":
        path = str(Path(path).expanduser())

    url = URL.create("sqlite", database=path)
    engine = create_engine(url)
    configure_sqlite_foreign_keys(engine)
    return engine
