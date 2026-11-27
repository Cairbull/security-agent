from datetime import datetime, timedelta, timezone
import json

import httpx
import pytest
from sqlalchemy import text

from security_agent import application
from security_agent.config import Settings
from security_agent.sync.clock import FakeClock
from security_agent.sync.errors import SyncExecutionError
from security_agent.sync.scheduler_models import ScheduleAction


NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)


def _settings(database_path):
    return Settings.from_env({"SECURITY_AGENT_DATABASE_PATH": str(database_path)})


def _catalog():
    return {
        "catalogVersion": "2026.01.10",
        "dateReleased": "2026-01-10T00:00:00.000Z",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-3942",
                "vendorProject": "Vendor",
                "product": "Product",
                "vulnerabilityName": "Vulnerability",
                "dateAdded": "2021-01-01",
                "shortDescription": "Description",
                "requiredAction": "Apply update.",
                "dueDate": "2021-02-01",
                "notes": "Preserved field",
            }
        ],
    }


def _enable_cisa(engine, *, last_success_at=None):
    with engine.begin() as connection:
        connection.execute(text("UPDATE source SET enabled=1 WHERE code='cisa_kev'"))
        connection.execute(
            text(
                "UPDATE source_sync_state SET last_success_at=:last_success_at "
                "WHERE source_id=(SELECT id FROM source WHERE code='cisa_kev')"
            ),
            {"last_success_at": last_success_at},
        )


def _mock_http_client(monkeypatch, handler):
    original_client = httpx.Client
    clients = []

    def factory(_settings):
        client = original_client(transport=httpx.MockTransport(handler))
        clients.append(client)
        return client

    monkeypatch.setattr(application, "create_cisa_kev_http_client", factory)
    return clients


def test_initial_full_snapshot_uses_shared_engine_and_updates_success_timestamp(
    inventory_database, inventory_engine, monkeypatch
):
    _enable_cisa(inventory_engine)
    clock = FakeClock(NOW)
    monkeypatch.setattr(application, "SystemClock", lambda: clock)
    clients = _mock_http_client(
        monkeypatch,
        lambda _request: httpx.Response(200, json=_catalog()),
    )

    result = application.run_cisa_kev_sync(_settings(inventory_database))

    assert result.decision.action is ScheduleAction.START_INITIAL
    assert result.sync_result is not None
    assert result.sync_result.status == "succeeded"
    assert result.sync_result.session_pending is False
    assert result.sync_result.records_created == 1
    assert len(clients) == 1
    assert clients[0].is_closed
    with inventory_engine.connect() as connection:
        state = connection.execute(
            text(
                "SELECT status,last_success_at,last_initial_completed_at,data_watermark,"
                "active_sync_session,cursor,active_run_id,lease_expires_at "
                "FROM source_sync_state WHERE source_id="
                "(SELECT id FROM source WHERE code='cisa_kev')"
            )
        ).one()
        stored = connection.execute(
            text(
                "SELECT r.external_record_id,rev.payload_json,rev.source_url "
                "FROM source_record AS r JOIN source_record_revision AS rev "
                "ON rev.source_record_id=r.id WHERE r.source_id="
                "(SELECT id FROM source WHERE code='cisa_kev')"
            )
        ).one()
    assert state.status == "succeeded"
    assert state.last_success_at == "2026-01-10T00:00:00.000000Z"
    assert state.last_initial_completed_at is None
    assert state.data_watermark is None
    assert state.active_sync_session is None
    assert state.cursor is None
    assert state.active_run_id is None
    assert state.lease_expires_at is None
    assert stored.external_record_id == "CVE-2021-3942"
    assert json.loads(stored.payload_json) == _catalog()["vulnerabilities"][0]
    assert stored.source_url == "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def test_failed_full_snapshot_preserves_previous_last_success(
    inventory_database, inventory_engine, monkeypatch
):
    previous_success = "2026-01-08T00:00:00.000000Z"
    _enable_cisa(inventory_engine, last_success_at=previous_success)
    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    clients = _mock_http_client(
        monkeypatch,
        lambda _request: httpx.Response(404, json={"message": "private response"}),
    )

    with pytest.raises(SyncExecutionError) as exc_info:
        application.run_cisa_kev_sync(_settings(inventory_database))

    assert exc_info.value.error_code == "COLLECTOR_RESPONSE_ERROR"
    assert "private response" not in str(exc_info.value)
    assert clients[0].is_closed
    with inventory_engine.connect() as connection:
        state = connection.execute(
            text(
                "SELECT status,last_success_at,active_sync_session,cursor,"
                "active_run_id,lease_expires_at,last_error_code "
                "FROM source_sync_state WHERE source_id="
                "(SELECT id FROM source WHERE code='cisa_kev')"
            )
        ).one()
        run = connection.execute(
            text(
                "SELECT status,error_code,records_received FROM source_run "
                "WHERE source_id=(SELECT id FROM source WHERE code='cisa_kev')"
            )
        ).one()
        saved = connection.execute(
            text(
                "SELECT COUNT(*) FROM source_record WHERE source_id="
                "(SELECT id FROM source WHERE code='cisa_kev')"
            )
        ).scalar_one()
    assert state.status == "failed"
    assert state.last_success_at == previous_success
    assert state.active_sync_session is not None
    assert json.loads(state.active_sync_session)["mode"] == "full_snapshot"
    assert state.cursor is None
    assert state.active_run_id is None
    assert state.lease_expires_at is None
    assert state.last_error_code == "COLLECTOR_RESPONSE_ERROR"
    assert run.status == "failed"
    assert run.error_code == "COLLECTOR_RESPONSE_ERROR"
    assert run.records_received == 0
    assert saved == 0


def test_full_snapshot_does_not_delete_records_missing_from_catalog(
    inventory_database, inventory_engine, monkeypatch
):
    _enable_cisa(inventory_engine)
    first_clock = FakeClock(NOW - timedelta(days=1))
    monkeypatch.setattr(application, "SystemClock", lambda: first_clock)
    clients = _mock_http_client(
        monkeypatch,
        lambda _request: httpx.Response(200, json=_catalog()),
    )

    first_result = application.run_cisa_kev_sync(_settings(inventory_database))

    assert first_result.sync_result is not None
    assert first_result.sync_result.records_created == 1
    assert clients[-1].is_closed

    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    clients = _mock_http_client(
        monkeypatch,
        lambda _request: httpx.Response(
            200,
            json={
                "catalogVersion": "2026.01.10",
                "dateReleased": "2026-01-10T00:00:00.000Z",
                "count": 0,
                "vulnerabilities": [],
            },
        ),
    )

    second_result = application.run_cisa_kev_sync(_settings(inventory_database))

    assert second_result.decision.action is ScheduleAction.START_FULL_SNAPSHOT
    assert second_result.sync_result is not None
    assert second_result.sync_result.records_created == 0
    assert clients[-1].is_closed
    with inventory_engine.connect() as connection:
        saved_count = connection.execute(
            text(
                "SELECT COUNT(*) FROM source_record WHERE source_id="
                "(SELECT id FROM source WHERE code='cisa_kev')"
            )
        ).scalar_one()
        revision_count = connection.execute(
            text(
                "SELECT COUNT(*) FROM source_record_revision AS revision "
                "JOIN source_record AS record "
                "ON record.id=revision.source_record_id "
                "WHERE record.source_id="
                "(SELECT id FROM source WHERE code='cisa_kev')"
            )
        ).scalar_one()
    assert saved_count == 1
    assert revision_count == 1
