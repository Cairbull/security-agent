import pytest

from security_agent.config import ConfigurationError, Settings


def test_settings_use_safe_defaults():
    settings = Settings.from_env({})

    assert settings.database_path.as_posix() == "data/security-agent.sqlite3"
    assert settings.log_level == "INFO"


def test_settings_read_environment_values():
    settings = Settings.from_env(
        {
            "SECURITY_AGENT_DATABASE_PATH": "var/agent.sqlite3",
            "SECURITY_AGENT_LOG_LEVEL": "debug",
        }
    )

    assert settings.database_path.as_posix() == "var/agent.sqlite3"
    assert settings.log_level == "DEBUG"


def test_invalid_log_level_does_not_echo_value():
    sensitive_value = "secret-value"

    with pytest.raises(ConfigurationError) as exc_info:
        Settings.from_env({"SECURITY_AGENT_LOG_LEVEL": sensitive_value})

    assert sensitive_value not in str(exc_info.value)


def test_empty_database_path_is_rejected():
    with pytest.raises(ConfigurationError, match="must not be empty"):
        Settings.from_env({"SECURITY_AGENT_DATABASE_PATH": "  "})
