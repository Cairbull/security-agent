import pytest


@pytest.fixture
def inventory_database(tmp_path):
    pytest.importorskip("sqlalchemy")
    pytest.importorskip("alembic")

    from security_agent.migration_runner import upgrade_database

    database_path = tmp_path / "inventory-test.sqlite3"
    upgrade_database(database_path)
    return database_path


@pytest.fixture
def inventory_engine(inventory_database):
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(inventory_database)
    try:
        yield engine
    finally:
        engine.dispose()
