from io import StringIO

import pytest

from security_agent.cli import main


class InteractiveInput(StringIO):
    def isatty(self):
        return True


def test_cli_can_record_unknown_required_components(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))

    assert main(["inventory", "set-os", "--presence", "unknown"]) == 0
    assert main(["inventory", "set-nginx", "--presence", "unknown"]) == 0
    assert main(["inventory", "show"]) == 0

    output = capsys.readouterr().out
    assert "revision 1" in output
    assert "revision 2" in output
    assert "complete" in output
    assert "operating_system: unknown" in output
    assert "nginx: unknown" in output


def test_cli_marks_a_missing_component_as_unrecorded_not_absent(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    assert main(["inventory", "set-os", "--presence", "unknown"]) == 0

    assert main(["inventory", "show"]) == 0

    output = capsys.readouterr().out
    assert "incomplete" in output
    assert "nginx: not recorded (snapshot incomplete)" in output


def test_cli_requires_explicit_confirmation_for_noninteractive_migration(
    tmp_path, monkeypatch, capsys
):
    target = tmp_path / "must-not-be-created.sqlite3"
    monkeypatch.setattr("sys.stdin", StringIO(""))

    result = main(["db", "upgrade", "--database", str(target)])

    assert result == 2
    assert "requires the explicit --yes flag" in capsys.readouterr().err
    assert not target.exists()


def test_cli_migration_requires_database_argument(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["db", "upgrade"])

    captured = capsys.readouterr()
    assert exc_info.value.code == 2
    assert "--database" in captured.err
    assert "required" in captured.err


def test_declined_interactive_migration_does_not_create_target(
    tmp_path, monkeypatch, capsys
):
    target = tmp_path / "not-created" / "inventory.sqlite3"
    monkeypatch.setattr("sys.stdin", InteractiveInput("no\n"))

    result = main(["db", "upgrade", "--database", str(target)])

    captured = capsys.readouterr()
    assert result == 1
    assert "Migration cancelled" in captured.out
    assert not target.exists()
    assert not target.parent.exists()


def test_cli_yes_flag_explicitly_confirms_migration_target(
    tmp_path, monkeypatch, capsys
):
    target = tmp_path / "confirmed.sqlite3"
    called = []
    monkeypatch.setattr(
        "security_agent.migration_runner.upgrade_database",
        lambda path: called.append(path),
    )

    result = main(["db", "upgrade", "--database", str(target), "--yes"])

    assert result == 0
    assert called == [target.resolve()]
    assert "Database migrations applied" in capsys.readouterr().out


def test_inventory_show_does_not_create_an_uninitialized_database(
    tmp_path, monkeypatch, capsys
):
    database_path = tmp_path / "missing" / "inventory.sqlite3"
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(database_path))

    result = main(["inventory", "show"])

    assert result == 2
    assert not database_path.exists()
    assert "not initialized" in capsys.readouterr().err


class _FakeDiscoveryRunner:
    """Injected stand-in for the discovery CommandRunner; executes nothing."""

    def __init__(self, results):
        self._results = results
        self.calls = []

    def run(self, command):
        self.calls.append(command)
        return self._results[command]


def _patch_discovery_runner(monkeypatch, results):
    fake = _FakeDiscoveryRunner(results)
    monkeypatch.setattr(
        "security_agent.cli._create_discovery_command_runner", lambda: fake
    )
    return fake


def _cli_success(command, stdout):
    from security_agent.inventory.discovery.runner import (
        CommandOutcome,
        CommandResult,
    )

    return CommandResult(
        command=command,
        outcome=CommandOutcome.SUCCESS,
        exit_code=0,
        stdout=stdout,
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )


def _cli_failed(command):
    from security_agent.inventory.discovery.runner import (
        CommandOutcome,
        CommandResult,
    )

    return CommandResult(
        command=command,
        outcome=CommandOutcome.FAILED,
        exit_code=1,
        stdout="",
        stderr="",
        stdout_truncated=False,
        stderr_truncated=False,
    )


def _default_probe_results():
    from security_agent.inventory.discovery.runner import DiscoveryCommand

    return {
        DiscoveryCommand.OS_RELEASE: _cli_success(
            DiscoveryCommand.OS_RELEASE,
            "ID=ubuntu\nVERSION_ID=26.04\nVERSION_CODENAME=resolute\n",
        ),
        DiscoveryCommand.INSTALLED_PACKAGES: _cli_success(
            DiscoveryCommand.INSTALLED_PACKAGES,
            "nginx\tinstall ok installed\t1.24.0-2ubuntu7\n",
        ),
    }


def test_cli_discover_applies_initial_inventory_with_fake_runner(
    inventory_database, monkeypatch, capsys
):
    from security_agent.inventory.discovery.runner import DiscoveryCommand

    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    fake = _patch_discovery_runner(monkeypatch, _default_probe_results())

    assert main(["inventory", "discover"]) == 0

    output = capsys.readouterr().out
    assert "Discovery status: applied" in output
    assert "revision 2 saved" in output
    assert "operating_system" in output
    assert "nginx" in output
    assert fake.calls == [
        DiscoveryCommand.OS_RELEASE,
        DiscoveryCommand.INSTALLED_PACKAGES,
    ]

    assert main(["inventory", "show"]) == 0
    shown = capsys.readouterr().out
    assert "complete" in shown
    assert "Recorded via: discovery" in shown


def test_cli_discover_rerun_reports_no_change(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    _patch_discovery_runner(monkeypatch, _default_probe_results())

    assert main(["inventory", "discover"]) == 0
    capsys.readouterr()

    assert main(["inventory", "discover"]) == 0

    output = capsys.readouterr().out
    assert "Discovery status: no_change" in output
    assert "No Inventory snapshot was created." in output


def test_cli_discover_partial_exits_one_and_lists_probe_failures(
    inventory_database, monkeypatch, capsys
):
    from security_agent.inventory.discovery.runner import DiscoveryCommand

    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    results = _default_probe_results()
    results[DiscoveryCommand.INSTALLED_PACKAGES] = _cli_failed(
        DiscoveryCommand.INSTALLED_PACKAGES
    )
    _patch_discovery_runner(monkeypatch, results)

    assert main(["inventory", "discover"]) == 1

    output = capsys.readouterr().out
    assert "Discovery status: partial" in output
    assert "Probe failures:" in output
    assert "installed_packages: command_failed" in output


def test_cli_discover_failed_with_existing_inventory_exits_one(
    inventory_database, monkeypatch, capsys
):
    from security_agent.inventory.discovery.runner import DiscoveryCommand

    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    assert (
        main(
            [
                "inventory",
                "set-os",
                "--presence",
                "present",
                "--distribution-name",
                "Ubuntu",
                "--distribution-version",
                "24.04",
            ]
        )
        == 0
    )
    # A complete existing Inventory is required for the blocking FAILED path;
    # an incomplete one would gap-fill with unknowns (PARTIAL).
    assert (
        main(
            [
                "inventory",
                "set-nginx",
                "--presence",
                "unknown",
            ]
        )
        == 0
    )
    capsys.readouterr()

    results = _default_probe_results()
    results[DiscoveryCommand.OS_RELEASE] = _cli_failed(DiscoveryCommand.OS_RELEASE)
    _patch_discovery_runner(monkeypatch, results)

    assert main(["inventory", "discover"]) == 1

    output = capsys.readouterr().out
    assert "Discovery status: failed" in output
    assert "No Inventory snapshot was created." in output
    assert "blocked" in output


def test_cli_discover_preserves_manual_values_without_the_overwrite_flag(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    assert (
        main(
            [
                "inventory",
                "set-os",
                "--presence",
                "present",
                "--distribution-name",
                "Ubuntu",
                "--distribution-version",
                "24.04",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "inventory",
                "set-nginx",
                "--presence",
                "present",
                "--package-name",
                "nginx",
                "--package-version",
                "1.18.6-1ubuntu1.8",
                "--installation-source",
                "apt",
            ]
        )
        == 0
    )
    capsys.readouterr()
    _patch_discovery_runner(monkeypatch, _default_probe_results())

    assert main(["inventory", "discover"]) == 0

    output = capsys.readouterr().out
    assert "Discovery status: no_change" in output
    assert "manual_value_preserved" in output

    assert main(["inventory", "discover", "--allow-manual-overwrite"]) == 0

    output = capsys.readouterr().out
    assert "Discovery status: applied" in output
    assert "updated" in output
