import dataclasses
import inspect
import subprocess
from enum import StrEnum
from types import MappingProxyType

import pytest

from security_agent.inventory.discovery import runner as runner_module
from security_agent.inventory.discovery.runner import (
    ALLOWED_EXECUTABLES,
    COMMAND_TIMEOUT_SECONDS,
    DISCOVERY_COMMANDS,
    MAX_CAPTURED_OUTPUT_BYTES,
    CommandOutcome,
    CommandResult,
    CommandRunner,
    DiscoveryCommand,
    SubprocessCommandRunner,
)


class FakeSubprocessRun:
    """Injected stand-in for ``subprocess.run``; records calls, executes nothing."""

    def __init__(self, *, completed=None, error=None):
        self.completed = completed
        self.error = error
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if self.error is not None:
            raise self.error
        return self.completed


def _runner(fake):
    return SubprocessCommandRunner(subprocess_run=fake)


def _completed(argv, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(
        args=argv, returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_success_returns_zero_exit_code_and_captured_output():
    fake = FakeSubprocessRun(
        completed=_completed(["cat", "/etc/os-release"], stdout='NAME="Ubuntu"\n')
    )

    result = _runner(fake).run(DiscoveryCommand.OS_RELEASE)

    assert result == CommandResult(
        command=DiscoveryCommand.OS_RELEASE,
        outcome=CommandOutcome.SUCCESS,
        exit_code=0,
        stdout='NAME="Ubuntu"\n',
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )


def test_subprocess_is_called_with_fixed_safe_arguments():
    fake = FakeSubprocessRun(
        completed=_completed(["cat", "/etc/os-release"], stdout="x")
    )

    _runner(fake).run(DiscoveryCommand.OS_RELEASE)

    assert fake.calls == [
        (
            ["cat", "/etc/os-release"],
            {
                "shell": False,
                "capture_output": True,
                "text": True,
                "timeout": COMMAND_TIMEOUT_SECONDS,
            },
        )
    ]
    assert COMMAND_TIMEOUT_SECONDS == 10.0


@pytest.mark.parametrize("returncode", [1, 2, 127, -15])
def test_nonzero_exit_is_classified_as_failed(returncode):
    fake = FakeSubprocessRun(
        completed=_completed(["uname", "-sr"], returncode=returncode, stderr="boom\n")
    )

    result = _runner(fake).run(DiscoveryCommand.KERNEL_RELEASE)

    assert result.outcome is CommandOutcome.FAILED
    assert result.exit_code == returncode
    assert result.stderr == "boom\n"
    assert result.stdout == ""


def test_timeout_is_classified_without_output():
    error = subprocess.TimeoutExpired(
        list(DISCOVERY_COMMANDS[DiscoveryCommand.INSTALLED_PACKAGES]),
        COMMAND_TIMEOUT_SECONDS,
    )
    fake = FakeSubprocessRun(error=error)

    result = _runner(fake).run(DiscoveryCommand.INSTALLED_PACKAGES)

    assert result == CommandResult(
        command=DiscoveryCommand.INSTALLED_PACKAGES,
        outcome=CommandOutcome.TIMED_OUT,
        exit_code=None,
        stdout="",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )
    assert len(fake.calls) == 1


def test_missing_executable_is_classified():
    error = FileNotFoundError(2, "No such file or directory")
    fake = FakeSubprocessRun(error=error)

    result = _runner(fake).run(DiscoveryCommand.NGINX_VERSION)

    assert result == CommandResult(
        command=DiscoveryCommand.NGINX_VERSION,
        outcome=CommandOutcome.EXECUTABLE_MISSING,
        exit_code=None,
        stdout="",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )


def test_stdout_is_bounded_to_64_kib_with_truncation_flag():
    oversized = "x" * (MAX_CAPTURED_OUTPUT_BYTES + 100)
    fake = FakeSubprocessRun(
        completed=_completed(["dpkg-query", "-W"], stdout=oversized, stderr="warn")
    )

    result = _runner(fake).run(DiscoveryCommand.INSTALLED_PACKAGES)

    assert result.stdout_truncated is True
    assert len(result.stdout.encode("utf-8")) == MAX_CAPTURED_OUTPUT_BYTES
    assert result.stderr_truncated is False
    assert result.stderr == "warn"


def test_output_at_exact_limit_is_not_truncated():
    exact = "x" * MAX_CAPTURED_OUTPUT_BYTES
    fake = FakeSubprocessRun(
        completed=_completed(["uname", "-sr"], stdout=exact)
    )

    result = _runner(fake).run(DiscoveryCommand.KERNEL_RELEASE)

    assert result.stdout == exact
    assert result.stdout_truncated is False


def test_truncation_cuts_on_a_valid_utf8_boundary():
    # "é" is two UTF-8 bytes; 64 KiB holds exactly 32768 of them, so the cut
    # lands on a character boundary and no replacement characters appear.
    oversized = "é" * 40000
    fake = FakeSubprocessRun(
        completed=_completed(["dpkg-query", "-W"], stdout=oversized)
    )

    result = _runner(fake).run(DiscoveryCommand.INSTALLED_PACKAGES)

    assert result.stdout_truncated is True
    assert len(result.stdout.encode("utf-8")) <= MAX_CAPTURED_OUTPUT_BYTES
    assert result.stdout == "é" * (MAX_CAPTURED_OUTPUT_BYTES // 2)


def test_allowlist_is_fixed_and_covers_every_command():
    assert ALLOWED_EXECUTABLES == frozenset({"cat", "uname", "dpkg-query", "nginx"})
    assert set(DISCOVERY_COMMANDS) == set(DiscoveryCommand)
    for argv in DISCOVERY_COMMANDS.values():
        assert isinstance(argv, tuple)
        assert argv[0] in ALLOWED_EXECUTABLES
        assert all(isinstance(part, str) for part in argv)


def test_installed_packages_probe_is_pinned_to_the_status_aware_argv():
    # Stage 6.4: the dpkg-query probe carries package, status and version.
    # Stage 6.6.3: the query is scoped to the exact "nginx" package.
    # The argv stays fully hardcoded; no caller input reaches it.
    assert DISCOVERY_COMMANDS[DiscoveryCommand.INSTALLED_PACKAGES] == (
        "dpkg-query",
        "-W",
        "-f=${Package}\t${Status}\t${Version}\n",
        "nginx",
    )

    fake = FakeSubprocessRun(
        completed=_completed(
            ["dpkg-query", "-W", "-f=${Package}\t${Status}\t${Version}\n", "nginx"],
            stdout="",
        )
    )

    _runner(fake).run(DiscoveryCommand.INSTALLED_PACKAGES)

    assert fake.calls == [
        (
            ["dpkg-query", "-W", "-f=${Package}\t${Status}\t${Version}\n", "nginx"],
            {
                "shell": False,
                "capture_output": True,
                "text": True,
                "timeout": COMMAND_TIMEOUT_SECONDS,
            },
        )
    ]


def test_installed_packages_probe_keeps_the_record_format_and_a_literal_package_name():
    # Stage 6.6.3 regression pin: the record format is byte-identical to the
    # pre-scoping probe (the parser contract) and the scope selector is the
    # literal package name "nginx" — dpkg pattern characters would turn the
    # exact-name query into a pattern query.
    argv = DISCOVERY_COMMANDS[DiscoveryCommand.INSTALLED_PACKAGES]

    assert argv[:3] == (
        "dpkg-query",
        "-W",
        "-f=${Package}\t${Status}\t${Version}\n",
    )
    assert argv[3] == "nginx"
    assert not any(character in argv[3] for character in "*?[]")


@pytest.mark.parametrize(
    "stdout",
    ["", "nginx\tinstall ok ", "error output\n"],
)
def test_failed_exit_with_any_stdout_stays_failed_and_preserves_stdout(stdout):
    # Stage 6.6.3: dpkg's documented package-not-found exit (non-zero with
    # empty stdout) and a failed command carrying partial or error output
    # are both FAILED results with stdout preserved verbatim; neither shape
    # is ever parsed as package evidence.
    fake = FakeSubprocessRun(
        completed=_completed(
            ["dpkg-query", "-W", "-f=${Package}\t${Status}\t${Version}\n", "nginx"],
            returncode=1,
            stdout=stdout,
        )
    )

    result = _runner(fake).run(DiscoveryCommand.INSTALLED_PACKAGES)

    assert result.outcome is CommandOutcome.FAILED
    assert result.exit_code == 1
    assert result.stdout == stdout


def test_every_command_runs_its_fixed_argv():
    for command in DiscoveryCommand:
        fake = FakeSubprocessRun(
            completed=_completed(list(DISCOVERY_COMMANDS[command]), stdout="")
        )

        result = _runner(fake).run(command)

        assert result.outcome is CommandOutcome.SUCCESS
        assert fake.calls[0][0] == list(DISCOVERY_COMMANDS[command])


def test_command_referencing_non_allowlisted_executable_fails_closed(monkeypatch):
    fake = FakeSubprocessRun(
        completed=_completed(["sh"], stdout="should never run")
    )
    monkeypatch.setattr(
        runner_module,
        "DISCOVERY_COMMANDS",
        MappingProxyType({DiscoveryCommand.OS_RELEASE: ("sh", "-c", "id")}),
    )

    with pytest.raises(RuntimeError, match="allowlisted executable"):
        _runner(fake).run(DiscoveryCommand.OS_RELEASE)

    assert fake.calls == []


def test_unknown_command_string_is_rejected():
    fake = FakeSubprocessRun(completed=_completed(["rm"], stdout=""))

    with pytest.raises(ValueError, match="Unknown discovery command"):
        _runner(fake).run("rm")

    assert fake.calls == []


def test_discovery_command_has_exact_values_and_is_str_enum():
    assert issubclass(DiscoveryCommand, StrEnum)
    assert frozenset(command.value for command in DiscoveryCommand) == {
        "os_release",
        "kernel_release",
        "installed_packages",
        "nginx_version",
    }


def test_command_outcome_has_exact_values_and_is_str_enum():
    assert issubclass(CommandOutcome, StrEnum)
    assert frozenset(outcome.value for outcome in CommandOutcome) == {
        "success",
        "failed",
        "timed_out",
        "executable_missing",
    }


@pytest.mark.parametrize(
    "outcome, exit_code",
    [
        (CommandOutcome.SUCCESS, 1),
        (CommandOutcome.FAILED, 0),
        (CommandOutcome.FAILED, None),
        (CommandOutcome.TIMED_OUT, 0),
        (CommandOutcome.EXECUTABLE_MISSING, 1),
    ],
)
def test_command_result_rejects_inconsistent_exit_codes(outcome, exit_code):
    with pytest.raises(ValueError):
        CommandResult(
            command=DiscoveryCommand.OS_RELEASE,
            outcome=outcome,
            exit_code=exit_code,
            stdout="",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
        )


def test_command_result_rejects_oversized_output():
    with pytest.raises(ValueError, match=str(MAX_CAPTURED_OUTPUT_BYTES)):
        CommandResult(
            command=DiscoveryCommand.OS_RELEASE,
            outcome=CommandOutcome.SUCCESS,
            exit_code=0,
            stdout="x" * (MAX_CAPTURED_OUTPUT_BYTES + 1),
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
        )


def test_command_result_rejects_wrong_types():
    with pytest.raises(TypeError, match="stdout must be a string"):
        CommandResult(
            command=DiscoveryCommand.OS_RELEASE,
            outcome=CommandOutcome.SUCCESS,
            exit_code=0,
            stdout=123,
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
        )
    with pytest.raises(TypeError, match="outcome must be a CommandOutcome"):
        CommandResult(
            command=DiscoveryCommand.OS_RELEASE,
            outcome="success",
            exit_code=0,
            stdout="",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
        )


def test_command_result_is_immutable():
    result = CommandResult(
        command=DiscoveryCommand.OS_RELEASE,
        outcome=CommandOutcome.SUCCESS,
        exit_code=0,
        stdout="",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )

    with pytest.raises(dataclasses.FrozenInstanceError):
        result.stdout = "changed"


def test_runner_is_usable_through_the_command_runner_interface():
    fake = FakeSubprocessRun(
        completed=_completed(["uname", "-sr"], stdout="Linux test\n")
    )
    runner: CommandRunner = _runner(fake)

    result = runner.run(DiscoveryCommand.KERNEL_RELEASE)

    assert result.stdout == "Linux test\n"
    assert result.outcome is CommandOutcome.SUCCESS


def test_default_backend_is_subprocess_run():
    default = inspect.signature(
        SubprocessCommandRunner.__init__
    ).parameters["subprocess_run"].default

    assert default is subprocess.run