"""Explicit SQLite engine creation; importing this module has no DB effects."""

from pathlib import Path
from typing import Union

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine, URL


def create_sqlite_engine(database_path: Union[str, Path]) -> Engine:
    """Create an engine without connecting, creating a file, or running DDL.

    Callers explicitly open connections when needed. Parent directories are not
    created implicitly; deployment/setup code must provision them deliberately.
    """
    path = str(database_path)
    if path != ":memory:":
        path = str(Path(path).expanduser())

    url = URL.create("sqlite", database=path)
    return create_engine(url)
