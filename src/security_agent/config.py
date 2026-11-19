"""Application configuration loaded from environment variables."""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional


_LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}


class ConfigurationError(ValueError):
    """Raised when application configuration is invalid."""


@dataclass(frozen=True)
class Settings:
    database_path: Path
    log_level: str

    @classmethod
    def from_env(
        cls, environ: Optional[Mapping[str, str]] = None
    ) -> "Settings":
        values = os.environ if environ is None else environ

        raw_database_path = values.get(
            "SECURITY_AGENT_DATABASE_PATH", "data/security-agent.sqlite3"
        )
        if not raw_database_path.strip():
            raise ConfigurationError(
                "SECURITY_AGENT_DATABASE_PATH must not be empty."
            )

        raw_log_level = values.get("SECURITY_AGENT_LOG_LEVEL", "INFO")
        log_level = raw_log_level.strip().upper()
        if log_level not in _LOG_LEVELS:
            raise ConfigurationError(
                "SECURITY_AGENT_LOG_LEVEL must be a supported logging level."
            )

        return cls(
            database_path=Path(raw_database_path).expanduser(),
            log_level=log_level,
        )
