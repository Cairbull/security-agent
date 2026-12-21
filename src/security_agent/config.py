"""Application configuration loaded from environment variables."""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Optional

from security_agent.sync.policy import (
    ErrorPolicy,
    ExecutionPolicy,
    NetworkPolicy,
    SchedulePolicy,
    SyncPolicy,
    WindowPolicy,
)


_LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}


class ConfigurationError(ValueError):
    """Raised when application configuration is invalid."""


@dataclass(frozen=True)
class Settings:
    database_path: Path
    log_level: str
    sync_policy: SyncPolicy = field(default_factory=SyncPolicy)
    nvd_api_key: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None
    assessment_prefilter_enabled: bool = False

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

        sync_policy = _sync_policy_from_env(values)
        raw_nvd_api_key = values.get("NVD_API_KEY")
        nvd_api_key = (
            raw_nvd_api_key.strip()
            if isinstance(raw_nvd_api_key, str) and raw_nvd_api_key.strip()
            else None
        )

        return cls(
            database_path=Path(raw_database_path).expanduser(),
            log_level=log_level,
            sync_policy=sync_policy,
            nvd_api_key=nvd_api_key,
            telegram_bot_token=_optional_env(values, "TELEGRAM_BOT_TOKEN"),
            telegram_chat_id=_optional_env(values, "TELEGRAM_CHAT_ID"),
            assessment_prefilter_enabled=_env_bool(
                values,
                "SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED",
                False,
            ),
        )


def _sync_policy_from_env(values: Mapping[str, str]) -> SyncPolicy:
    """Build synchronization policy exclusively from Settings input values."""
    defaults = SyncPolicy()
    try:
        return SyncPolicy(
            schedule=SchedulePolicy(
                incremental_interval=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_INCREMENTAL_INTERVAL_SECONDS",
                    defaults.schedule.incremental_interval,
                ),
                reconciliation_interval=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_RECONCILIATION_INTERVAL_SECONDS",
                    defaults.schedule.reconciliation_interval,
                ),
                cisa_kev_full_snapshot_interval_seconds=_env_int(
                    values,
                    "SECURITY_AGENT_CISA_KEV_SYNC_INTERVAL_SECONDS",
                    defaults.schedule.cisa_kev_full_snapshot_interval_seconds,
                ),
                nginx_security_full_snapshot_interval_seconds=_env_int(
                    values,
                    "SECURITY_AGENT_NGINX_SECURITY_SYNC_INTERVAL_SECONDS",
                    defaults.schedule.nginx_security_full_snapshot_interval_seconds,
                ),
                ubuntu_oval_full_snapshot_interval_seconds=_env_int(
                    values,
                    "SECURITY_AGENT_UBUNTU_OVAL_SYNC_INTERVAL_SECONDS",
                    defaults.schedule.ubuntu_oval_full_snapshot_interval_seconds,
                ),
            ),
            window=WindowPolicy(
                initial_overlap_days=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_INITIAL_OVERLAP_DAYS",
                    defaults.window.initial_overlap_days,
                ),
                max_window_days=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_MAX_WINDOW_DAYS",
                    defaults.window.max_window_days,
                ),
                incremental_overlap_days=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_INCREMENTAL_OVERLAP_DAYS",
                    defaults.window.incremental_overlap_days,
                ),
                reconciliation_lookback_days=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_RECONCILIATION_LOOKBACK_DAYS",
                    defaults.window.reconciliation_lookback_days,
                ),
                reconciliation_overlap_days=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_RECONCILIATION_OVERLAP_DAYS",
                    defaults.window.reconciliation_overlap_days,
                ),
            ),
            execution=ExecutionPolicy(
                max_pages_per_run=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_MAX_PAGES_PER_RUN",
                    defaults.execution.max_pages_per_run,
                ),
                max_run_duration_seconds=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_MAX_RUN_DURATION_SECONDS",
                    defaults.execution.max_run_duration_seconds,
                ),
                lease_duration_seconds=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_LEASE_DURATION_SECONDS",
                    defaults.execution.lease_duration_seconds,
                ),
            ),
            network=NetworkPolicy(
                request_timeout_seconds=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_REQUEST_TIMEOUT_SECONDS",
                    defaults.network.request_timeout_seconds,
                ),
                max_attempts=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_MAX_ATTEMPTS",
                    defaults.network.max_attempts,
                ),
                retry_delays_seconds=_env_int_tuple(
                    values,
                    "SECURITY_AGENT_SYNC_RETRY_DELAYS_SECONDS",
                    defaults.network.retry_delays_seconds,
                ),
                max_backoff_seconds=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_MAX_BACKOFF_SECONDS",
                    defaults.network.max_backoff_seconds,
                ),
            ),
            error=ErrorPolicy(
                parsing_retry_delay_seconds=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_PARSING_RETRY_DELAY_SECONDS",
                    defaults.error.parsing_retry_delay_seconds,
                ),
                parsing_failures_before_review=_env_int(
                    values,
                    "SECURITY_AGENT_SYNC_PARSING_FAILURES_BEFORE_REVIEW",
                    defaults.error.parsing_failures_before_review,
                ),
            ),
        )
    except ConfigurationError:
        raise
    except (TypeError, ValueError) as error:
        raise ConfigurationError(
            "Invalid synchronization policy configuration: {}".format(error)
        ) from error


def _optional_env(values: Mapping[str, str], name: str) -> str | None:
    raw_value = values.get(name)
    if raw_value is None:
        return None
    if not isinstance(raw_value, str):
        raise ConfigurationError("{} must be text.".format(name))
    normalized = raw_value.strip()
    return normalized or None


def _env_bool(values: Mapping[str, str], name: str, default: bool) -> bool:
    """Strict boolean parsing: only ``true``/``false`` (case-insensitive)."""
    raw_value = values.get(name)
    if raw_value is None:
        return default
    if not isinstance(raw_value, str):
        raise ConfigurationError(
            "{} must be text containing 'true' or 'false'.".format(name)
        )
    normalized = raw_value.strip().lower()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise ConfigurationError(
        "{} must be 'true' or 'false'.".format(name)
    )


def _env_int(values: Mapping[str, str], name: str, default: int) -> int:
    raw_value = values.get(name)
    if raw_value is None:
        return default
    if not isinstance(raw_value, str):
        raise ConfigurationError("{} must be text containing a whole number.".format(name))
    normalized = raw_value.strip()
    if not normalized or not normalized.isdecimal():
        raise ConfigurationError("{} must be a whole number.".format(name))
    try:
        return int(normalized)
    except (ValueError, OverflowError) as error:
        raise ConfigurationError("{} must be a whole number.".format(name)) from error


def _env_int_tuple(
    values: Mapping[str, str], name: str, default: tuple[int, ...]
) -> tuple[int, ...]:
    raw_value = values.get(name)
    if raw_value is None:
        return default
    if not isinstance(raw_value, str):
        raise ConfigurationError(
            "{} must be text containing comma-separated whole numbers.".format(name)
        )
    normalized = raw_value.strip()
    if not normalized:
        return ()

    parts = normalized.split(",")
    if any(not part.strip() or not part.strip().isdecimal() for part in parts):
        raise ConfigurationError(
            "{} must be a comma-separated list of whole numbers.".format(name)
        )
    try:
        return tuple(int(part.strip()) for part in parts)
    except (ValueError, OverflowError) as error:
        raise ConfigurationError(
            "{} must be a comma-separated list of whole numbers.".format(name)
        ) from error
