"""Safe, allowlisted command execution for inventory discovery.

Stage 6.2 building block only: no OS/Nginx parsers, DiscoveryService, CLI or
database wiring yet. The runner executes fixed, read-only discovery probes on
the owner's own VPS. Callers select a ``DiscoveryCommand`` enum member; they
can never supply executables, paths, arguments or shell strings. Every
invocation runs through ``subprocess.run`` with an argv list, ``shell=False``,
captured text output and a fixed timeout. No sudo or elevated privileges are
used. Expected failures (non-zero exit, timeout, missing executable) are
classified into ``CommandResult`` outcomes instead of raising.
"""

import subprocess
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Callable, Final, Mapping, Protocol

COMMAND_TIMEOUT_SECONDS: Final = 10.0
MAX_CAPTURED_OUTPUT_BYTES: Final = 64 * 1024


class DiscoveryCommand(StrEnum):
    """Fixed read-only discovery probes; each maps to one allowlisted argv."""

    OS_RELEASE = "os_release"
    KERNEL_RELEASE = "kernel_release"
    INSTALLED_PACKAGES = "installed_packages"
    NGINX_VERSION = "nginx_version"


# Fixed executable allowlist. Probes are chosen from the MVP inventory scope
# (OS and Nginx facts, read-only); extending it is a scope decision, not a
# caller option.
ALLOWED_EXECUTABLES: Final = frozenset({"cat", "uname", "dpkg-query", "nginx"})

# Command -> complete fixed argv. Arguments live here as module constants so
# no caller-controlled value ever reaches subprocess.
DISCOVERY_COMMANDS: Final = MappingProxyType(
    {
        DiscoveryCommand.OS_RELEASE: ("cat", "/etc/os-release"),
        DiscoveryCommand.KERNEL_RELEASE: ("uname", "-sr"),
        # Fixed output format: package name, TAB, dpkg status
        # ("<want> ok <state>"), TAB, version — one record per line.
        # Stage 6.6.3: scoped to the exact "nginx" package so the probe
        # returns one database record instead of the full package listing
        # (the verified VPS listing exceeded the 64 KiB capture cap). A
        # package absent from the dpkg database exits non-zero with no
        # record; the runner classifies that FAILED and discovery records
        # "unknown", never "absent".
        DiscoveryCommand.INSTALLED_PACKAGES: (
            "dpkg-query",
            "-W",
            "-f=${Package}\t${Status}\t${Version}\n",
            "nginx",
        ),
        DiscoveryCommand.NGINX_VERSION: ("nginx", "-v"),
    }
)


class CommandOutcome(StrEnum):
    """Classification of one discovery command execution."""

    SUCCESS = "success"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    EXECUTABLE_MISSING = "executable_missing"


@dataclass(frozen=True)
class CommandResult:
    """Immutable outcome of one allowlisted discovery command execution."""

    command: DiscoveryCommand
    outcome: CommandOutcome
    exit_code: int | None
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool

    def __post_init__(self) -> None:
        if not isinstance(self.command, DiscoveryCommand):
            raise TypeError("command must be a DiscoveryCommand.")
        if not isinstance(self.outcome, CommandOutcome):
            raise TypeError("outcome must be a CommandOutcome.")
        if self.exit_code is not None and type(self.exit_code) is not int:
            raise TypeError("exit_code must be an integer or None.")
        for field_name in ("stdout", "stderr"):
            value = getattr(self, field_name)
            if not isinstance(value, str):
                raise TypeError("{} must be a string.".format(field_name))
            if len(value.encode("utf-8")) > MAX_CAPTURED_OUTPUT_BYTES:
                raise ValueError(
                    "{} must not exceed {} bytes.".format(
                        field_name, MAX_CAPTURED_OUTPUT_BYTES
                    )
                )
        for field_name in ("stdout_truncated", "stderr_truncated"):
            if not isinstance(getattr(self, field_name), bool):
                raise TypeError("{} must be a bool.".format(field_name))
        self._validate_exit_code_consistency()

    def _validate_exit_code_consistency(self) -> None:
        if self.outcome is CommandOutcome.SUCCESS and self.exit_code != 0:
            raise ValueError("SUCCESS results must carry exit code 0.")
        if self.outcome is CommandOutcome.FAILED and (
            self.exit_code is None or self.exit_code == 0
        ):
            raise ValueError("FAILED results must carry a non-zero exit code.")
        if (
            self.outcome in (CommandOutcome.TIMED_OUT, CommandOutcome.EXECUTABLE_MISSING)
            and self.exit_code is not None
        ):
            raise ValueError(
                "TIMED_OUT and EXECUTABLE_MISSING results must not carry an exit code."
            )


class CommandRunner(Protocol):
    """Executes one allowlisted discovery command and classifies the outcome."""

    def run(self, command: DiscoveryCommand) -> CommandResult:
        """Return the classified result; expected failures never raise."""
        ...


class SubprocessCommandRunner:
    """Default :class:`CommandRunner` backed by ``subprocess.run``.

    ``subprocess_run`` is injectable so tests never execute real system
    commands; production assemblies use the default ``subprocess.run``.
    """

    def __init__(
        self,
        subprocess_run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    ) -> None:
        self._subprocess_run = subprocess_run

    def run(self, command: DiscoveryCommand) -> CommandResult:
        argv = _resolve_argv(command)
        try:
            completed = self._subprocess_run(
                list(argv),
                shell=False,
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            # Partial output is discarded on timeout: the result stays
            # deterministic and bounded instead of carrying a truncated,
            # unparseable snapshot.
            return _empty_result(command, CommandOutcome.TIMED_OUT)
        except FileNotFoundError:
            return _empty_result(command, CommandOutcome.EXECUTABLE_MISSING)
        exit_code = completed.returncode
        outcome = CommandOutcome.SUCCESS if exit_code == 0 else CommandOutcome.FAILED
        stdout, stdout_truncated = _bound_output(completed.stdout or "")
        stderr, stderr_truncated = _bound_output(completed.stderr or "")
        return CommandResult(
            command=command,
            outcome=outcome,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
        )


def _resolve_argv(command: DiscoveryCommand) -> tuple[str, ...]:
    if command not in DISCOVERY_COMMANDS:
        raise ValueError("Unknown discovery command: {}.".format(command))
    argv = DISCOVERY_COMMANDS[command]
    if not argv or argv[0] not in ALLOWED_EXECUTABLES:
        raise RuntimeError(
            "Discovery command {} is not backed by an allowlisted executable.".format(
                command
            )
        )
    return argv


def _empty_result(command: DiscoveryCommand, outcome: CommandOutcome) -> CommandResult:
    return CommandResult(
        command=command,
        outcome=outcome,
        exit_code=None,
        stdout="",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )


def _bound_output(text: str) -> tuple[str, bool]:
    encoded = text.encode("utf-8")
    if len(encoded) <= MAX_CAPTURED_OUTPUT_BYTES:
        return text, False
    # Cut at the byte cap and drop an incomplete trailing character so the
    # retained output stays valid UTF-8 within the bound.
    return encoded[:MAX_CAPTURED_OUTPUT_BYTES].decode("utf-8", errors="ignore"), True


__all__ = [
    "ALLOWED_EXECUTABLES",
    "COMMAND_TIMEOUT_SECONDS",
    "DISCOVERY_COMMANDS",
    "MAX_CAPTURED_OUTPUT_BYTES",
    "CommandOutcome",
    "CommandResult",
    "CommandRunner",
    "DiscoveryCommand",
    "SubprocessCommandRunner",
]