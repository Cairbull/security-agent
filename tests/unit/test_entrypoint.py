import os
import subprocess
from pathlib import Path

import pytest


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
ENTRYPOINT_SOURCE = REPOSITORY_ROOT / "docker" / "entrypoint.sh"
HARDCODED_SECRET_PATH = "/run/secrets/security-agent.env"


def _stub_agent(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "security-agent"
    stub.write_text(
        """#!/bin/sh
printf 'ARGS'
for arg in "$@"; do
    printf '|%s' "$arg"
done
printf '\\n'
printf 'NVD_API_KEY=<%s>\\n' "${NVD_API_KEY-__UNSET__}"
printf 'TELEGRAM_BOT_TOKEN=<%s>\\n' "${TELEGRAM_BOT_TOKEN-__UNSET__}"
printf 'TELEGRAM_CHAT_ID=<%s>\\n' "${TELEGRAM_CHAT_ID-__UNSET__}"
printf 'UNRELATED=<%s>\\n' "${UNRELATED-__UNSET__}"
printf 'line=<%s>\\n' "${line-__UNSET__}"
printf 'trimmed=<%s>\\n' "${trimmed-__UNSET__}"
printf 'name=<%s>\\n' "${name-__UNSET__}"
printf 'value=<%s>\\n' "${value-__UNSET__}"
printf 'seen_keys=<%s>\\n' "${seen_keys-__UNSET__}"
printf 'line_number=<%s>\\n' "${line_number-__UNSET__}"
"""
    )
    stub.chmod(0o755)
    return bin_dir


def _prepare_entrypoint(tmp_path: Path, secret_path: Path) -> Path:
    source = ENTRYPOINT_SOURCE.read_text()
    assert HARDCODED_SECRET_PATH in source
    script = tmp_path / "entrypoint.sh"
    script.write_text(source.replace(HARDCODED_SECRET_PATH, str(secret_path)))
    script.chmod(0o755)
    return script


def _run_entrypoint(
    tmp_path: Path,
    secret_path: Path,
    *args: str,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    bin_dir = _stub_agent(tmp_path)
    script = _prepare_entrypoint(tmp_path, secret_path)
    environment = {
        "PATH": "{}:/usr/bin:/bin".format(bin_dir),
        "HOME": str(tmp_path),
    }
    if extra_env:
        environment.update(extra_env)
    return subprocess.run(
        ["/bin/sh", str(script), *args],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=10,
    )


def _environment_value(result: subprocess.CompletedProcess[str], name: str) -> str:
    prefix = name + "=<"
    for line in result.stdout.splitlines():
        if line.startswith(prefix) and line.endswith(">"):
            return line[len(prefix) : -1]
    raise AssertionError("missing {} in {}".format(name, result.stdout))


def test_missing_secret_file_fails_before_starting_agent(tmp_path):
    secret_path = tmp_path / "missing.env"

    result = _run_entrypoint(tmp_path, secret_path, "--version")

    assert result.returncode != 0
    assert result.stdout == ""
    assert "missing" in result.stderr
    assert str(secret_path) in result.stderr


def test_directory_secret_path_fails_before_starting_agent(tmp_path):
    secret_path = tmp_path / "secret.env"
    secret_path.mkdir()

    result = _run_entrypoint(tmp_path, secret_path, "--help")

    assert result.returncode != 0
    assert result.stdout == ""
    assert "directory" in result.stderr
    assert "not a regular file" in result.stderr
    assert str(secret_path) in result.stderr


def test_symbolic_link_secret_path_fails_before_starting_agent(tmp_path):
    target = tmp_path / "target.env"
    target.write_text("NVD_API_KEY=value\n")
    secret_path = tmp_path / "secret.env"
    secret_path.symlink_to(target)

    result = _run_entrypoint(tmp_path, secret_path, "--version")

    assert result.returncode != 0
    assert result.stdout == ""
    assert "symbolic link" in result.stderr
    assert "not a regular file" in result.stderr


def test_unreadable_secret_file_fails_before_starting_agent(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root can read mode 000 files")
    secret_path = tmp_path / "secret.env"
    secret_path.write_text("NVD_API_KEY=unreadable-value\n")
    secret_path.chmod(0o000)
    try:
        result = _run_entrypoint(tmp_path, secret_path, "--version")
    finally:
        secret_path.chmod(0o600)

    assert result.returncode != 0
    assert result.stdout == ""
    assert "not readable" in result.stderr
    assert str(secret_path) in result.stderr
    assert "unreadable-value" not in result.stderr


@pytest.mark.parametrize(
    ("content", "line_number", "message"),
    [
        ("malformed secret line\n", 1, "expected KEY=VALUE"),
        ("NVD_API_KEY=ok\nmissing-equals\n", 2, "expected KEY=VALUE"),
        ("=value\n", 1, "invalid variable name"),
        ("1INVALID=value\n", 1, "invalid variable name"),
        ("INVALID-NAME=value\n", 1, "invalid variable name"),
        ("export NVD_API_KEY=value\n", 1, "invalid variable name"),
        ("  NVD_API_KEY=value\n", 1, "invalid variable name"),
        ("\n# comment\nNVD_API_KEY=ok\nbad line\n", 4, "expected KEY=VALUE"),
    ],
)
def test_malformed_lines_fail_with_line_number_and_without_contents(
    tmp_path, content, line_number, message
):
    secret_path = tmp_path / "secret.env"
    secret_path.write_text(content)

    result = _run_entrypoint(tmp_path, secret_path, "--help")

    assert result.returncode != 0
    assert result.stdout == ""
    assert "line {}".format(line_number) in result.stderr
    assert message in result.stderr
    for line in content.splitlines():
        if line and not line.startswith("#") and "=" in line:
            value = line.split("=", 1)[1]
            if value:
                assert value not in result.stderr
    assert "malformed secret line" not in result.stderr
    assert "missing-equals" not in result.stderr
    assert "bad line" not in result.stderr
    assert "export NVD_API_KEY" not in result.stderr


def test_duplicate_keys_fail_with_line_number_without_exposing_secret_values(tmp_path):
    secret_path = tmp_path / "secret.env"
    secret_path.write_text(
        "SECRET_KEY_NAME=first-secret-value\n"
        "# comment\n"
        "SECRET_KEY_NAME=second-secret-value\n"
    )

    result = _run_entrypoint(tmp_path, secret_path, "--version")

    assert result.returncode != 0
    assert result.stdout == ""
    assert "duplicate key" in result.stderr
    assert "line 3" in result.stderr
    assert "first-secret-value" not in result.stderr
    assert "second-secret-value" not in result.stderr
    assert "SECRET_KEY_NAME" not in result.stderr
    assert "SECRET_KEY_NAME=second-secret-value" not in result.stderr


def test_empty_and_comment_only_file_allows_help_and_optional_values_stay_unset(tmp_path):
    secret_path = tmp_path / "secret.env"
    secret_path.write_text("\n   \n# full-line comment with = and $(value)\n")

    result = _run_entrypoint(tmp_path, secret_path, "--help")

    assert result.returncode == 0
    assert result.stderr == ""
    assert result.stdout.splitlines()[0] == "ARGS|--help"
    assert _environment_value(result, "NVD_API_KEY") == "__UNSET__"
    assert _environment_value(result, "TELEGRAM_BOT_TOKEN") == "__UNSET__"
    assert _environment_value(result, "TELEGRAM_CHAT_ID") == "__UNSET__"


def test_valid_values_are_literal_no_shell_execution_and_override_environment(tmp_path):
    marker = tmp_path / "should-not-exist"
    comment_marker = tmp_path / "comment-should-not-exist"
    literal_value = (
        ' leading=value,10 # literal $HOME `touch {}` $(touch {}) '
        '"double" \'single\' \\backslash'
    ).format(marker, marker)
    secret_path = tmp_path / "secret.env"
    secret_path.write_text(
        (
            "# comment $(touch {})\n"
            "   # indented comment\n"
            "\n"
            "NVD_API_KEY={}\n"
            "TELEGRAM_BOT_TOKEN=\n"
            "TELEGRAM_CHAT_ID=chat-id\n"
            "FUTURE_SETTING=future-value\n"
            "SECURITY_AGENT_SYNC_RETRY_DELAYS_SECONDS=10,30"
        ).format(comment_marker, literal_value)
    )

    result = _run_entrypoint(
        tmp_path,
        secret_path,
        "--version",
        "argument with spaces",
        "--unknown",
        extra_env={
            "NVD_API_KEY": "from-container",
            "UNRELATED": "preserved",
        },
    )

    assert result.returncode == 0
    assert result.stderr == ""
    assert result.stdout.splitlines()[0] == "ARGS|--version|argument with spaces|--unknown"
    assert _environment_value(result, "NVD_API_KEY") == literal_value
    assert _environment_value(result, "TELEGRAM_BOT_TOKEN") == ""
    assert _environment_value(result, "TELEGRAM_CHAT_ID") == "chat-id"
    assert _environment_value(result, "UNRELATED") == "preserved"
    assert not marker.exists()
    assert not comment_marker.exists()


def test_variables_named_like_entrypoint_internals_are_exported_literally(tmp_path):
    secret_path = tmp_path / "secret.env"
    secret_path.write_text(
        "line=line-value\n"
        "trimmed=trimmed-value\n"
        "name=name-value\n"
        "value=value-value\n"
        "seen_keys=seen-keys-value\n"
        "line_number=42\n"
        "NVD_API_KEY=after-internals\n"
    )

    result = _run_entrypoint(tmp_path, secret_path, "--version")

    assert result.returncode == 0
    assert result.stderr == ""
    assert _environment_value(result, "line") == "line-value"
    assert _environment_value(result, "trimmed") == "trimmed-value"
    assert _environment_value(result, "name") == "name-value"
    assert _environment_value(result, "value") == "value-value"
    assert _environment_value(result, "seen_keys") == "seen-keys-value"
    assert _environment_value(result, "line_number") == "42"
    assert _environment_value(result, "NVD_API_KEY") == "after-internals"


def test_empty_optional_assignments_are_valid_for_all_supported_file_format(tmp_path):
    secret_path = tmp_path / "secret.env"
    secret_path.write_text(
        "NVD_API_KEY=\n"
        "TELEGRAM_BOT_TOKEN=\n"
        "TELEGRAM_CHAT_ID=\n"
        "SECURITY_AGENT_SYNC_RETRY_DELAYS_SECONDS=10,30\n"
    )

    result = _run_entrypoint(tmp_path, secret_path, "check-config")

    assert result.returncode == 0
    assert result.stderr == ""
    assert result.stdout.splitlines()[0] == "ARGS|check-config"
    assert _environment_value(result, "NVD_API_KEY") == ""
    assert _environment_value(result, "TELEGRAM_BOT_TOKEN") == ""
    assert _environment_value(result, "TELEGRAM_CHAT_ID") == ""
