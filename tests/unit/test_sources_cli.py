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


def test_sources_history_renders_only_allowlisted_validation_diagnostic(
    inventory_database, monkeypatch, capsys
):
    from sqlalchemy import insert, select

    from security_agent.db import create_sqlite_engine
    from security_agent.sources.models import Source, SourceRun
    from security_agent.sync.errors import RecordValidationDiagnostic

    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(inventory_database))
    engine = create_sqlite_engine(inventory_database)
    try:
        with engine.begin() as connection:
            source_id = connection.execute(
                select(Source.id).where(Source.code == "nvd")
            ).scalar_one()
            connection.execute(
                insert(SourceRun).values(
                    source_id=source_id,
                    started_at="2026-11-26T00:00:00.000000Z",
                    finished_at="2026-11-26T00:01:00.000000Z",
                    status="failed",
                    error_code="SOURCE_RECORD_INVALID",
                    diagnostic_context=RecordValidationDiagnostic(
                        external_record_id="CVE-2026-1234",
                        category="payload_size_limit_exceeded",
                        payload_size_bytes=1_048_577,
                        phase="initial_history",
                        window_index=9,
                    ).to_json(),
                )
            )
    finally:
        engine.dispose()

    assert main(["sources", "history", "nvd"]) == 0
    output = capsys.readouterr().out
    assert "SOURCE_RECORD_INVALID" in output
    assert "category=payload_size_limit_exceeded" in output
    assert "CVE=CVE-2026-1234" in output
    assert "payload_bytes=1048577" in output
    assert "phase=initial_history" in output
    assert "window=9" in output
    assert "cursor" not in output.lower()
    assert "apiKey" not in output
    assert "payload_json" not in output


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
