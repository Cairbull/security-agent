import pytest

pytest.importorskip("sqlalchemy")

from sqlalchemy import insert, select

from security_agent.sources.models import Source, SourceRun, SourceSyncState
from security_agent.sources.store import (
    SourceNotFoundError,
    get_history,
    get_source,
    get_status,
    list_sources,
    set_source_enabled,
)


def test_sources_are_registered_disabled_with_never_run_state(inventory_engine):
    sources = list_sources(inventory_engine)

    assert [source["code"] for source in sources] == [
        "cisa_kev",
        "nginx_security",
        "nvd",
        "ubuntu_oval_cve_resolute",
    ]
    assert all(source["enabled"] is False for source in sources)
    assert all(source["status"] == "never_run" for source in sources)


def test_source_enable_disable_is_idempotent(inventory_engine):
    assert set_source_enabled(inventory_engine, "nvd", True) is True
    assert get_source(inventory_engine, "nvd")["enabled"] is True
    assert set_source_enabled(inventory_engine, "nvd", True) is False
    assert set_source_enabled(inventory_engine, "nvd", False) is True
    assert get_source(inventory_engine, "nvd")["enabled"] is False


def test_unknown_source_is_rejected(inventory_engine):
    with pytest.raises(SourceNotFoundError):
        get_source(inventory_engine, "missing")
    with pytest.raises(SourceNotFoundError):
        set_source_enabled(inventory_engine, "missing", True)
    with pytest.raises(SourceNotFoundError):
        get_status(inventory_engine, "missing")
    with pytest.raises(SourceNotFoundError):
        get_history(inventory_engine, "missing")


def test_status_and_history_expose_run_summary_without_error_text(inventory_engine):
    source_id = get_source(inventory_engine, "nvd")["id"]
    with inventory_engine.begin() as connection:
        connection.execute(
            insert(SourceRun.__table__).values(
                source_id=source_id,
                started_at="2026-01-01T00:00:00Z",
                finished_at="2026-01-01T00:01:00Z",
                status="failed",
                records_received=3,
                records_processed=2,
                records_created=1,
                records_updated=1,
                error_code="SOURCE_UNAVAILABLE",
            )
        )
        connection.execute(
            SourceSyncState.__table__.update()
            .where(SourceSyncState.source_id == source_id)
            .values(
                status="failed",
                last_attempt_at="2026-01-01T00:00:00Z",
                consecutive_failures=1,
                last_error_code="SOURCE_UNAVAILABLE",
            )
        )

    assert get_status(inventory_engine, "nvd")[0]["last_error_code"] == "SOURCE_UNAVAILABLE"
    history = get_history(inventory_engine, "nvd")
    assert history[0]["records_received"] == 3
    assert history[0]["error_code"] == "SOURCE_UNAVAILABLE"
    assert "error_message" not in history[0]


def test_invalid_history_limit_is_rejected(inventory_engine):
    with pytest.raises(ValueError, match="positive"):
        get_history(inventory_engine, limit=0)


def test_source_operations_do_not_write_inventory(inventory_engine):
    from security_agent.inventory.models import InventoryAsset, InventoryComponent, InventorySnapshot

    assert set_source_enabled(inventory_engine, "cisa_kev", True) is True
    with inventory_engine.connect() as connection:
        assert connection.execute(select(InventoryAsset.id)).all() == [(1,)]
        assert connection.execute(select(InventorySnapshot.id)).all() == []
        assert connection.execute(select(InventoryComponent.id)).all() == []
