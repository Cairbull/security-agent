from datetime import datetime, timedelta, timezone
import json

import httpx
import pytest
from sqlalchemy import insert, select, text, update

from security_agent import application
from security_agent.config import Settings
from security_agent.sources.models import Source, SourceRun
from security_agent.sources.record_store import save_record_revision
from security_agent.sync.clock import FakeClock
from security_agent.sync.errors import SyncExecutionError
from security_agent.sync.scheduler_models import ScheduleAction


NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)
_XML_URL = "https://raw.githubusercontent.com/nginx/nginx.org/main/xml/en/security_advisories.xml"


def _settings(database_path):
    return Settings.from_env({"SECURITY_AGENT_DATABASE_PATH": str(database_path)})


def _xml(*items):
    return (
        '<!DOCTYPE article SYSTEM "../../dtd/article.dtd">'
        '<article name="nginx security advisories"><section><security>'
        + "".join(items)
        + "</security></section></article>"
    ).encode()


def _item(*, name="Example advisory", good="1.31.10+", cve="2026-1234"):
    return (
        '<item name="{}" cve="{}" good="{}" '
        'vulnerable="1.21.4-1.31.9" advisory="https://my.f5.com/advisory/1" />'
    ).format(name, cve, good)


def _enable_nginx(engine, *, last_success_at=None):
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE source SET enabled=1 WHERE code='nginx_security'")
        )
        connection.execute(
            text(
                "UPDATE source_sync_state SET last_success_at=:last_success_at "
                "WHERE source_id=(SELECT id FROM source WHERE code='nginx_security')"
            ),
            {"last_success_at": last_success_at},
        )


def _mock_http(monkeypatch, handler):
    clients = []
    original_client = httpx.Client

    def factory(_settings):
        client = original_client(transport=httpx.MockTransport(handler))
        clients.append(client)
        return client

    monkeypatch.setattr(application, "create_nginx_security_http_client", factory)
    return clients


def _records(engine, source_code="nginx_security"):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT record.external_record_id, revision.payload_json, "
                "revision.revision_number FROM source_record AS record "
                "JOIN source_record_revision AS revision "
                "ON revision.source_record_id=record.id "
                "WHERE record.source_id=(SELECT id FROM source WHERE code=:code) "
                "ORDER BY record.external_record_id, revision.revision_number"
            ),
            {"code": source_code},
        ).all()


def test_initial_and_daily_snapshots_create_revisions_and_keep_missing_records(
    inventory_database, inventory_engine, monkeypatch
):
    _enable_nginx(inventory_engine)
    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    responses = [_xml(_item())]
    requests = []
    clients = _mock_http(
        monkeypatch,
        lambda request: (
            requests.append(request)
            or httpx.Response(200, content=responses.pop(0))
        ),
    )

    first = application.run_nginx_security_sync(_settings(inventory_database))

    assert first.decision.action is ScheduleAction.START_INITIAL
    assert first.sync_result is not None
    assert first.sync_result.session_pending is False
    assert first.sync_result.records_created == 1
    assert clients[-1].is_closed
    assert requests[0].url == _XML_URL
    assert _records(inventory_engine)[0].revision_number == 1
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET last_success_at=:last_success "
                "WHERE source_id=(SELECT id FROM source WHERE code='nginx_security')"
            ),
            {"last_success": (NOW - timedelta(days=1)).isoformat()},
        )

    responses.append(_xml(_item(name="Updated title", good="1.31.11+")))
    second = application.run_nginx_security_sync(_settings(inventory_database))

    assert second.decision.action is ScheduleAction.START_FULL_SNAPSHOT
    assert second.sync_result is not None
    assert second.sync_result.records_updated == 1
    assert [row.revision_number for row in _records(inventory_engine)] == [1, 2]
    assert clients[-1].is_closed
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET last_success_at=:last_success "
                "WHERE source_id=(SELECT id FROM source WHERE code='nginx_security')"
            ),
            {"last_success": (NOW - timedelta(days=1)).isoformat()},
        )

    responses.append(
        _xml(_item(name="Another advisory", cve="2026-9999", good="1.31.12+"))
    )
    third = application.run_nginx_security_sync(_settings(inventory_database))

    assert third.decision.action is ScheduleAction.START_FULL_SNAPSHOT
    assert third.sync_result is not None
    assert third.sync_result.records_created == 1
    records = _records(inventory_engine)
    assert {row.external_record_id for row in records} == {
        "CVE-2026-1234",
        "CVE-2026-9999",
    }
    assert len(records) == 3
    assert clients[-1].is_closed


def test_failed_or_structurally_incomplete_snapshot_preserves_last_success(
    inventory_database, inventory_engine, monkeypatch
):
    previous_success = "2026-01-08T00:00:00.000000Z"
    _enable_nginx(inventory_engine, last_success_at=previous_success)
    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    clients = _mock_http(
        monkeypatch,
        lambda _request: httpx.Response(
            200,
            content=b'<article><section><security><item name="partial" /></security></section></article>',
        ),
    )

    with pytest.raises(SyncExecutionError) as exc_info:
        application.run_nginx_security_sync(_settings(inventory_database))

    assert exc_info.value.error_code == "COLLECTOR_PARSING_ERROR"
    assert clients[0].is_closed
    assert _records(inventory_engine) == []
    with inventory_engine.connect() as connection:
        state = connection.execute(
            text(
                "SELECT status,last_success_at,active_sync_session,cursor,"
                "active_run_id,lease_expires_at,last_error_code "
                "FROM source_sync_state WHERE source_id="
                "(SELECT id FROM source WHERE code='nginx_security')"
            )
        ).one()
        run = connection.execute(
            text(
                "SELECT status,error_code,records_received FROM source_run "
                "WHERE source_id=(SELECT id FROM source WHERE code='nginx_security')"
            )
        ).one()
    assert state.status == "failed"
    assert state.last_success_at == previous_success
    assert json.loads(state.active_sync_session)["mode"] == "full_snapshot"
    assert state.cursor is None
    assert state.active_run_id is None
    assert state.lease_expires_at is None
    assert state.last_error_code == "COLLECTOR_PARSING_ERROR"
    assert run.status == "failed"
    assert run.error_code == "COLLECTOR_PARSING_ERROR"
    assert run.records_received == 0


def test_disabled_nginx_source_is_skipped_without_creating_http_client(
    inventory_database, inventory_engine, monkeypatch
):
    clients = _mock_http(
        monkeypatch, lambda _request: pytest.fail("disabled source made a request")
    )

    result = application.run_nginx_security_sync(_settings(inventory_database))

    assert result.decision.action is ScheduleAction.SOURCE_DISABLED
    assert result.sync_result is None
    assert clients == []


def test_nginx_record_with_same_cve_is_separate_from_nvd_and_cisa_records(
    inventory_database, inventory_engine, monkeypatch
):
    _enable_nginx(inventory_engine)
    source_ids = {}
    with inventory_engine.begin() as connection:
        for source_code in ("nvd", "cisa_kev"):
            source_id = connection.execute(
                select(Source.id).where(Source.code == source_code)
            ).scalar_one()
            source_ids[source_code] = source_id
            source_run_id = connection.execute(
                insert(SourceRun.__table__)
                .values(
                    source_id=source_id,
                    started_at="2026-01-01T00:00:00Z",
                    status="running",
                )
                .returning(SourceRun.id)
            ).scalar_one()
            save_record_revision(
                connection,
                source_id=source_id,
                source_run_id=source_run_id,
                external_record_id="CVE-2026-1234",
                payload_json=json.dumps({"source": source_code}),
                observed_at="2026-01-01T00:00:00Z",
            )
            connection.execute(
                update(SourceRun.__table__)
                .where(SourceRun.id == source_run_id)
                .values(status="succeeded", finished_at="2026-01-01T00:00:01Z")
            )

    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    _mock_http(
        monkeypatch,
        lambda _request: httpx.Response(200, content=_xml(_item())),
    )
    result = application.run_nginx_security_sync(_settings(inventory_database))

    assert result.sync_result is not None
    with inventory_engine.connect() as connection:
        ids = connection.execute(
            text(
                "SELECT source.code, record.id FROM source_record AS record "
                "JOIN source ON source.id=record.source_id "
                "WHERE record.external_record_id='CVE-2026-1234'"
            )
        ).all()
    assert {row.code for row in ids} == {"nvd", "cisa_kev", "nginx_security"}
    assert len({row.id for row in ids}) == 3
    assert source_ids["nvd"] != source_ids["cisa_kev"]
