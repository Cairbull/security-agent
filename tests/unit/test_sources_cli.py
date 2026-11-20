import pytest

pytest.importorskip("sqlalchemy")

from security_agent.cli import main


def test_sources_cli_lists_and_shows_registry(inventory_database, monkeypatch, capsys):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))

    assert main(["sources", "list"]) == 0
    assert "nvd" in capsys.readouterr().out
    assert main(["sources", "show", "nvd"]) == 0
    output = capsys.readouterr().out
    assert "Status: never_run" in output
    assert "Enabled: no" in output
    assert "Cursor: not set" in output


def test_sources_cli_enable_disable_status_and_history(
    inventory_database, monkeypatch, capsys
):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))

    assert main(["sources", "enable", "nvd"]) == 0
    assert "enabled" in capsys.readouterr().out
    assert main(["sources", "status", "nvd"]) == 0
    assert "never_run" in capsys.readouterr().out
    assert main(["sources", "history", "nvd"]) == 0
    assert "No source runs" in capsys.readouterr().out
    assert main(["sources", "disable", "nvd"]) == 0
    assert "disabled" in capsys.readouterr().out


def test_sources_cli_rejects_unknown_code(inventory_database, monkeypatch, capsys):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))

    assert main(["sources", "show", "missing"]) == 2
    assert "Unknown source code" in capsys.readouterr().err


def test_sources_cli_does_not_create_or_change_inventory(
    inventory_database, monkeypatch
):
    from sqlalchemy import select

    from security_agent.db import create_sqlite_engine
    from security_agent.inventory.models import InventoryAsset, InventorySnapshot

    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    assert main(["sources", "enable", "nvd"]) == 0
    engine = create_sqlite_engine(inventory_database)
    try:
        with engine.connect() as connection:
            assert connection.execute(select(InventoryAsset.asset_key)).all() == [
                ("default",)
            ]
            assert connection.execute(select(InventorySnapshot.id)).all() == []
    finally:
        engine.dispose()
