import pytest

from security_agent.cli import main


def test_check_config_succeeds_without_printing_configuration(monkeypatch, capsys):
    monkeypatch.delenv("SECURITY_AGENT_DATABASE_PATH", raising=False)
    monkeypatch.delenv("SECURITY_AGENT_LOG_LEVEL", raising=False)

    result = main(["check-config"])

    captured = capsys.readouterr()
    assert result == 0
    assert "data/security-agent.sqlite3" not in captured.out
    assert "data/security-agent.sqlite3" not in captured.err


def test_help_option_exits_successfully(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])

    captured = capsys.readouterr()
    assert exc_info.value.code == 0
    assert "usage: security-agent" in captured.out
    assert "check-config" in captured.out


def test_version_option_exits_successfully(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])

    captured = capsys.readouterr()
    assert exc_info.value.code == 0
    assert captured.out.startswith("security-agent ")


def test_running_without_command_prints_help(capsys):
    result = main([])

    captured = capsys.readouterr()
    assert result == 0
    assert "usage: security-agent" in captured.out
    assert "check-config" in captured.out


def test_check_config_reports_invalid_configuration_without_values(
    monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_LOG_LEVEL", "sensitive-input")

    result = main(["check-config"])

    captured = capsys.readouterr()
    assert result == 2
    assert "sensitive-input" not in captured.err
    assert "Invalid application configuration" in captured.err
