"""Explicit Alembic migration entry point."""

from pathlib import Path
from typing import Union


def upgrade_database(database_path: Union[str, Path]) -> None:
    """Upgrade only the explicitly supplied SQLite database to the latest head."""
    from alembic import command
    from alembic.config import Config

    package_directory = Path(__file__).resolve().parent
    migration_directory = package_directory / "migrations"
    project_config = package_directory.parents[1] / "alembic.ini"
    config = Config(str(project_config)) if project_config.is_file() else Config()
    config.set_main_option("script_location", str(migration_directory))
    config.attributes["database_path"] = str(Path(database_path).expanduser().resolve())
    command.upgrade(config, "head")
