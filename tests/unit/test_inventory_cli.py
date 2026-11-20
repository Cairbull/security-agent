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
