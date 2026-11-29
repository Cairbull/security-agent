from alembic import context

from security_agent.db import create_sqlite_engine
from security_agent.inventory.models import Base
from security_agent.sources import models as source_models  # noqa: F401
from security_agent.vulnerability import models as vulnerability_models  # noqa: F401


config = context.config
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    raise RuntimeError("Offline migrations are not supported; provide --database.")


def run_migrations_online() -> None:
    database_path = config.attributes.get("database_path")
    if not database_path:
        raise RuntimeError("An explicit database path is required for migrations.")

    engine = create_sqlite_engine(database_path)
    try:
        with engine.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                render_as_batch=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
