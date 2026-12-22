from pathlib import Path

import pytest

from security_agent.config import ConfigurationError, Settings


def test_settings_use_safe_defaults():
    settings = Settings.from_env({})

    assert settings.database_path.as_posix() == "data/security-agent.sqlite3"
    assert settings.log_level == "INFO"
    assert settings.sync_policy.schedule.incremental_interval == 3600
    assert settings.sync_policy.schedule.reconciliation_interval == 259200
    assert settings.sync_policy.schedule.cisa_kev_full_snapshot_interval_seconds == 86400
    assert settings.sync_policy.schedule.nginx_security_full_snapshot_interval_seconds == 86400
    assert settings.sync_policy.schedule.ubuntu_oval_full_snapshot_interval_seconds == 86400
    assert settings.sync_policy.window.initial_overlap_days == 7
    assert settings.sync_policy.window.max_window_days == 120
    assert settings.sync_policy.window.incremental_overlap_days == 7
    assert settings.sync_policy.window.reconciliation_lookback_days == 30
    assert settings.sync_policy.window.reconciliation_overlap_days == 3
    assert settings.sync_policy.execution.max_pages_per_run == 100
    assert settings.sync_policy.execution.max_run_duration_seconds == 300
    assert settings.sync_policy.execution.lease_duration_seconds == 300
    assert settings.sync_policy.network.request_timeout_seconds == 30
    assert settings.sync_policy.network.max_attempts == 3
    assert settings.sync_policy.network.retry_delays_seconds == (10, 30)
    assert settings.sync_policy.network.max_backoff_seconds == 60
    assert settings.sync_policy.error.parsing_retry_delay_seconds == 900
    assert settings.sync_policy.error.parsing_failures_before_review == 2


def test_settings_read_environment_values():
    settings = Settings.from_env(
        {
            "SECURITY_AGENT_DATABASE_PATH": "var/agent.sqlite3",
            "SECURITY_AGENT_LOG_LEVEL": "debug",
        }
    )

    assert settings.database_path.as_posix() == "var/agent.sqlite3"
    assert settings.log_level == "DEBUG"


def test_settings_read_nvd_api_key_from_mapping():
    settings = Settings.from_env({"NVD_API_KEY": "  test-key  "})

    assert settings.nvd_api_key == "test-key"


def test_settings_read_nvd_api_key_from_process_environment(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "environment-key")

    settings = Settings.from_env()

    assert settings.nvd_api_key == "environment-key"


@pytest.mark.parametrize("value", [None, "", "   "])
def test_settings_leave_nvd_api_key_unset_for_empty_values(value):
    environment = {} if value is None else {"NVD_API_KEY": value}

    settings = Settings.from_env(environment)

    assert settings.nvd_api_key is None


def test_settings_parse_sync_policy_environment_values():
    settings = Settings.from_env(
        {
            "SECURITY_AGENT_SYNC_INCREMENTAL_INTERVAL_SECONDS": "7200",
            "SECURITY_AGENT_SYNC_RECONCILIATION_INTERVAL_SECONDS": "172800",
            "SECURITY_AGENT_CISA_KEV_SYNC_INTERVAL_SECONDS": "43200",
            "SECURITY_AGENT_NGINX_SECURITY_SYNC_INTERVAL_SECONDS": "21600",
            "SECURITY_AGENT_UBUNTU_OVAL_SYNC_INTERVAL_SECONDS": "10800",
            "SECURITY_AGENT_SYNC_INITIAL_OVERLAP_DAYS": "5",
            "SECURITY_AGENT_SYNC_MAX_WINDOW_DAYS": "90",
            "SECURITY_AGENT_SYNC_INCREMENTAL_OVERLAP_DAYS": "4",
            "SECURITY_AGENT_SYNC_RECONCILIATION_LOOKBACK_DAYS": "21",
            "SECURITY_AGENT_SYNC_RECONCILIATION_OVERLAP_DAYS": "2",
            "SECURITY_AGENT_SYNC_MAX_PAGES_PER_RUN": "50",
            "SECURITY_AGENT_SYNC_MAX_RUN_DURATION_SECONDS": "240",
            "SECURITY_AGENT_SYNC_LEASE_DURATION_SECONDS": "180",
            "SECURITY_AGENT_SYNC_REQUEST_TIMEOUT_SECONDS": "20",
            "SECURITY_AGENT_SYNC_MAX_ATTEMPTS": "2",
            "SECURITY_AGENT_SYNC_RETRY_DELAYS_SECONDS": " 8 ",
            "SECURITY_AGENT_SYNC_MAX_BACKOFF_SECONDS": "45",
            "SECURITY_AGENT_SYNC_PARSING_RETRY_DELAY_SECONDS": "600",
            "SECURITY_AGENT_SYNC_PARSING_FAILURES_BEFORE_REVIEW": "3",
        }
    )

    policy = settings.sync_policy
    assert policy.schedule.incremental_interval == 7200
    assert policy.schedule.reconciliation_interval == 172800
    assert policy.schedule.cisa_kev_full_snapshot_interval_seconds == 43200
    assert policy.schedule.nginx_security_full_snapshot_interval_seconds == 21600
    assert policy.schedule.ubuntu_oval_full_snapshot_interval_seconds == 10800
    assert policy.window.initial_overlap_days == 5
    assert policy.window.max_window_days == 90
    assert policy.window.incremental_overlap_days == 4
    assert policy.window.reconciliation_lookback_days == 21
    assert policy.window.reconciliation_overlap_days == 2
    assert policy.execution.max_pages_per_run == 50
    assert policy.execution.max_run_duration_seconds == 240
    assert policy.execution.lease_duration_seconds == 180
    assert policy.network.request_timeout_seconds == 20
    assert policy.network.max_attempts == 2
    assert policy.network.retry_delays_seconds == (8,)
    assert policy.network.max_backoff_seconds == 45
    assert policy.error.parsing_retry_delay_seconds == 600
    assert policy.error.parsing_failures_before_review == 3


def test_settings_reject_invalid_sync_policy_value_with_variable_name():
    with pytest.raises(ConfigurationError, match="SECURITY_AGENT_SYNC_MAX_PAGES_PER_RUN"):
        Settings.from_env({"SECURITY_AGENT_SYNC_MAX_PAGES_PER_RUN": "many"})


def test_settings_reject_inconsistent_retry_configuration():
    with pytest.raises(ConfigurationError, match="max_attempts - 1"):
        Settings.from_env(
            {
                "SECURITY_AGENT_SYNC_MAX_ATTEMPTS": "2",
                "SECURITY_AGENT_SYNC_RETRY_DELAYS_SECONDS": "10,30",
            }
        )


def test_invalid_log_level_does_not_echo_value():
    sensitive_value = "secret-value"

    with pytest.raises(ConfigurationError) as exc_info:
        Settings.from_env({"SECURITY_AGENT_LOG_LEVEL": sensitive_value})

    assert sensitive_value not in str(exc_info.value)


def test_empty_database_path_is_rejected():
    with pytest.raises(ConfigurationError, match="must not be empty"):
        Settings.from_env({"SECURITY_AGENT_DATABASE_PATH": "  "})


def test_prefilter_flag_defaults_to_enabled():
    settings = Settings.from_env({})

    assert settings.assessment_prefilter_enabled is True


def test_settings_constructor_defaults_prefilter_to_enabled():
    settings = Settings(database_path=Path("test.sqlite3"), log_level="INFO")

    assert settings.assessment_prefilter_enabled is True


def test_prefilter_flag_explicit_false_disables():
    settings = Settings.from_env(
        {"SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED": "false"}
    )

    assert settings.assessment_prefilter_enabled is False


@pytest.mark.parametrize(
    "value,expected",
    [
        ("true", True),
        ("false", False),
        ("TRUE", True),
        ("False", False),
        ("  true  ", True),
        (" false ", False),
    ],
)
def test_prefilter_flag_strict_boolean_parsing(value, expected):
    settings = Settings.from_env(
        {"SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED": value}
    )

    assert settings.assessment_prefilter_enabled is expected


@pytest.mark.parametrize("value", ["1", "0", "yes", "no", "on", "off", "", "  ", "truthy"])
def test_prefilter_flag_rejects_invalid_values(value):
    with pytest.raises(ConfigurationError, match="ASSESSMENT_PREFILTER_ENABLED"):
        Settings.from_env({"SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED": value})
