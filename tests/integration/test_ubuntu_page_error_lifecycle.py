"""Scheduled Ubuntu OVAL page-error lifecycle tests.

Covers the approved lifecycle for scheduled Ubuntu OVAL sessions only:
qualifying failures record a page error with a 15-minute cooldown, the
scheduler returns NOT_DUE until the retry is due, RETRY_PAGE retries the
exact same page, a second failure on that page sets needs_review while the
existing next_retry_at stays put, and a successful retry deletes the row
together with the page persistence. Non-qualifying error codes, other
sources and unscheduled (legacy) executions never record page errors.

All tests use temporary migrated SQLite databases, fake collectors or
mocked HTTP; no real network, VPS or production data is touched.
"""

import bz2
from datetime import datetime, timedelta, timezone
import logging

import httpx
import pytest
from sqlalchemy import select, text

from security_agent import application
from security_agent.collectors.contracts import CollectorPage, RawSourceRecord
from security_agent.collectors.errors import (
    CollectorCursorError,
    CollectorNetworkError,
    CollectorParsingError,
    CollectorRateLimitError,
    CollectorResponseError,
    CollectorTimeoutError,
)
from security_agent.collectors.fake import FakeCollector, FakeFailure
from security_agent.config import Settings
from security_agent.sources.models import Source
from security_agent.sync import engine as engine_module
from security_agent.sync.clock import FakeClock
from security_agent.sync.engine import run_source_sync
from security_agent.sync.errors import SyncExecutionError, SyncStaleDecisionError
from security_agent.sync.lease import _start_source_run
from security_agent.sync.page_errors import make_page_error_key
from security_agent.sync.policy import SyncPolicy
from security_agent.sync.scheduler import SyncScheduler
from security_agent.sync.scheduler_models import ScheduleAction, ScheduleDecision
from security_agent.sync.scheduler_repository import SqliteSchedulerRepository
from security_agent.sync.session_state import deserialize_active_sync_session
from security_agent.sync.sleeper import FakeSleeper


NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)
NOW_TEXT = "2026-01-10T00:00:00.000000Z"
DUE_TEXT = "2026-01-10T00:15:00.000000Z"
SOURCE_CODE = "ubuntu_oval_cve_resolute"

_OVAL_NS_DECL = 'xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"'
_LINUX_NS_DECL = (
    'xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"'
)


# -- helpers ---------------------------------------------------------------------


def _enable_source(engine, code=SOURCE_CODE):
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE source SET enabled = 1 WHERE code = :code"),
            {"code": code},
        )
        return connection.execute(
            select(Source.id).where(Source.code == code)
        ).scalar_one()


def _decision(engine, code=SOURCE_CODE, *, now=NOW):
    repository = SqliteSchedulerRepository(engine)
    state = repository.get_state(code)
    assert state is not None
    return SyncScheduler(SyncPolicy(), FakeClock(now)).schedule([state])[0]


def _run(engine, collector, decision, *, clock):
    return run_source_sync(
        engine,
        collector,
        decision=decision,
        policy=SyncPolicy(),
        clock=clock,
        sleeper=FakeSleeper(),
    )


def _parsing_failure_collector(code=SOURCE_CODE):
    return FakeCollector(
        code, {None: FakeFailure(CollectorParsingError, "malformed feed")}
    )


def _source_id(engine, code=SOURCE_CODE):
    with engine.connect() as connection:
        return connection.execute(
            select(Source.id).where(Source.code == code)
        ).scalar_one()


def _page_error_row(engine, code=SOURCE_CODE):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT source_id, page_error_key, session_id, phase, "
                "window_index, failure_count, next_retry_at, last_error_code, "
                "created_at, updated_at FROM sync_page_errors "
                "WHERE source_id = :source_id"
            ),
            {"source_id": _source_id(engine, code)},
        ).one_or_none()


def _sync_state_row(engine, code=SOURCE_CODE):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT status, needs_review, cursor, active_sync_session, "
                "active_run_id, last_error_code, consecutive_failures "
                "FROM source_sync_state WHERE source_id = :source_id"
            ),
            {"source_id": _source_id(engine, code)},
        ).one()


def _run_history(engine, code=SOURCE_CODE):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT status, error_code FROM source_run "
                "WHERE source_id = :source_id ORDER BY id"
            ),
            {"source_id": _source_id(engine, code)},
        ).all()


# -- first failure and cooldown --------------------------------------------------


def test_first_qualifying_failure_records_cooldown_and_preserves_session(
    inventory_engine,
):
    source_id = _enable_source(inventory_engine)
    decision = _decision(inventory_engine)
    assert decision.action is ScheduleAction.START_INITIAL

    with pytest.raises(SyncExecutionError) as exc_info:
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            decision,
            clock=FakeClock(NOW),
        )

    assert exc_info.value.error_code == "COLLECTOR_PARSING_ERROR"

    row = _page_error_row(inventory_engine)
    assert row is not None
    (
        row_source_id,
        row_key,
        row_session,
        row_phase,
        row_window,
        row_failures,
        row_retry_at,
        row_error_code,
        row_created,
        row_updated,
    ) = row
    assert row_source_id == source_id
    assert row_phase == "full_snapshot"
    assert row_window == 0
    assert row_failures == 1
    assert row_retry_at == DUE_TEXT
    assert row_error_code == "COLLECTOR_PARSING_ERROR"
    assert row_created == NOW_TEXT
    assert row_updated == NOW_TEXT

    status, needs_review, cursor, session_payload, active_run_id, last_error_code, _ = (
        _sync_state_row(inventory_engine)
    )
    assert status == "failed"
    assert needs_review == 0
    assert cursor is None
    assert last_error_code == "COLLECTOR_PARSING_ERROR"
    # The session is preserved so the retry resumes the exact same page.
    assert session_payload is not None
    saved_session = deserialize_active_sync_session(session_payload)
    assert saved_session.mode == "full_snapshot"
    assert saved_session.phase == "full_snapshot"
    assert row_session == saved_session.session_id
    assert row_key == make_page_error_key(
        saved_session.session_id, "full_snapshot", 0, None
    )
    assert active_run_id is None

    assert [tuple(item) for item in _run_history(inventory_engine)] == [
        ("failed", "COLLECTOR_PARSING_ERROR")
    ]


def test_scheduler_returns_not_due_until_the_cooldown_expires(inventory_engine):
    _enable_source(inventory_engine)
    decision = _decision(inventory_engine)
    with pytest.raises(SyncExecutionError):
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            decision,
            clock=FakeClock(NOW),
        )

    runs_before = len(_run_history(inventory_engine))
    not_due = _decision(inventory_engine)
    assert not_due.action is ScheduleAction.NOT_DUE
    assert not_due.reason == "waiting_for_page_retry"

    # A NOT_DUE decision is never executed: no run is acquired and no page is
    # processed.
    with pytest.raises(SyncStaleDecisionError):
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            not_due,
            clock=FakeClock(NOW),
        )
    assert len(_run_history(inventory_engine)) == runs_before

    # Exactly at the retry time the scheduler returns the exact-page decision.
    due = _decision(inventory_engine, now=NOW + timedelta(minutes=15))
    assert due.action is ScheduleAction.RETRY_PAGE
    assert due.page_error_key == _page_error_row(inventory_engine)[1]


# -- retry cycle -----------------------------------------------------------------


def test_retry_page_cycle_retries_the_exact_page_and_deletes_the_row_on_success(
    inventory_engine,
):
    source_id = _enable_source(inventory_engine)
    decision = _decision(inventory_engine)
    clock = FakeClock(NOW)
    with pytest.raises(SyncExecutionError):
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            decision,
            clock=clock,
        )
    first_row = _page_error_row(inventory_engine)
    assert first_row is not None

    clock.advance_wall(16 * 60)
    retry_decision = _decision(inventory_engine, now=clock.now())
    assert retry_decision.action is ScheduleAction.RETRY_PAGE
    assert retry_decision.page_error_key == first_row[1]
    assert retry_decision.session_id == first_row[2]

    collector = FakeCollector(SOURCE_CODE, {None: CollectorPage((), None, False)})
    result = _run(inventory_engine, collector, retry_decision, clock=clock)

    assert result.status == "succeeded"
    assert result.session_pending is False
    # The retry fetched the exact failed page: the same null cursor, once.
    assert len(collector.calls) == 1
    assert collector.calls[0][0] is None

    # The successful retry deleted only the matching page-error row and the
    # terminal full_snapshot finalization cleared session and cursor.
    assert _page_error_row(inventory_engine) is None
    status, needs_review, cursor, session_payload, active_run_id, last_error_code, _ = (
        _sync_state_row(inventory_engine)
    )
    assert status == "succeeded"
    assert needs_review == 0
    assert cursor is None
    assert session_payload is None
    assert active_run_id is None
    assert last_error_code is None

    assert [tuple(item) for item in _run_history(inventory_engine)] == [
        ("failed", "COLLECTOR_PARSING_ERROR"),
        ("succeeded", None),
    ]


def test_second_failure_on_the_same_page_sets_needs_review_and_keeps_retry_time(
    inventory_engine,
):
    source_id = _enable_source(inventory_engine)
    decision = _decision(inventory_engine)
    clock = FakeClock(NOW)
    with pytest.raises(SyncExecutionError):
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            decision,
            clock=clock,
        )
    first_row = _page_error_row(inventory_engine)
    assert first_row is not None

    # Exactly at the retry time the same page fails again.
    clock.advance_wall(15 * 60)
    retry_decision = _decision(inventory_engine, now=clock.now())
    assert retry_decision.action is ScheduleAction.RETRY_PAGE
    with pytest.raises(SyncExecutionError) as exc_info:
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            retry_decision,
            clock=clock,
        )
    assert exc_info.value.error_code == "COLLECTOR_PARSING_ERROR"

    second_row = _page_error_row(inventory_engine)
    assert second_row is not None
    # Same page identity, count advanced, retry timestamp and creation time
    # untouched; only the error code refresh and update time changed.
    assert second_row[1] == first_row[1]
    assert second_row[2] == first_row[2]
    assert second_row[3] == first_row[3]
    assert second_row[4] == first_row[4]
    assert second_row[5] == 2
    assert second_row[6] == DUE_TEXT
    assert second_row[8] == first_row[8]
    assert second_row[9] == DUE_TEXT

    status, needs_review, cursor, session_payload, *_ = _sync_state_row(
        inventory_engine
    )
    assert status == "failed"
    assert needs_review == 1
    assert cursor is None
    assert session_payload is not None

    # needs_review blocks the source until manual recovery.
    blocked = _decision(inventory_engine, now=clock.now())
    assert blocked.action is ScheduleAction.NEEDS_REVIEW
    assert blocked.reason == "operator_review_required"


# -- qualifying error classification ---------------------------------------------


class _MisbehavingPageCollector:
    """A collector that returns something that is not a CollectorPage."""

    source_code = SOURCE_CODE

    def fetch_page(self, cursor=None, context=None):
        return {"not": "a page"}


def test_invalid_collector_page_records_a_page_error(inventory_engine):
    _enable_source(inventory_engine)
    decision = _decision(inventory_engine)

    with pytest.raises(SyncExecutionError) as exc_info:
        _run(
            inventory_engine,
            _MisbehavingPageCollector(),
            decision,
            clock=FakeClock(NOW),
        )

    assert exc_info.value.error_code == "INVALID_COLLECTOR_PAGE"
    row = _page_error_row(inventory_engine)
    assert row is not None
    assert row[5] == 1
    assert row[6] == DUE_TEXT
    assert row[7] == "INVALID_COLLECTOR_PAGE"


def test_source_record_invalid_records_page_error_with_full_snapshot_diagnostic(
    inventory_engine,
):
    _enable_source(inventory_engine)
    decision = _decision(inventory_engine)
    invalid_record = RawSourceRecord(
        "oval:com.ubuntu.resolute:def:2025000100000000", {"value": object()}
    )
    page = CollectorPage((invalid_record,), None, False)

    with pytest.raises(SyncExecutionError) as exc_info:
        _run(
            inventory_engine,
            FakeCollector(SOURCE_CODE, {None: page}),
            decision,
            clock=FakeClock(NOW),
        )

    error = exc_info.value
    assert error.error_code == "SOURCE_RECORD_INVALID"
    # The full_snapshot diagnostic context is valid and kept on the error.
    assert error.diagnostic_context is not None
    assert error.diagnostic_context.phase == "full_snapshot"
    assert error.diagnostic_context.category == "payload_json_serialization_failed"

    row = _page_error_row(inventory_engine)
    assert row is not None
    assert row[7] == "SOURCE_RECORD_INVALID"
    assert row[6] == DUE_TEXT


@pytest.mark.parametrize(
    "error_type,expected_code",
    [
        (CollectorNetworkError, "COLLECTOR_NETWORK_ERROR"),
        (CollectorTimeoutError, "COLLECTOR_TIMEOUT_ERROR"),
        (CollectorRateLimitError, "COLLECTOR_RATE_LIMIT_ERROR"),
        (CollectorResponseError, "COLLECTOR_RESPONSE_ERROR"),
        (CollectorCursorError, "COLLECTOR_CURSOR_ERROR"),
    ],
)
def test_non_qualifying_collector_errors_never_record_page_errors(
    inventory_engine, error_type, expected_code
):
    _enable_source(inventory_engine)
    decision = _decision(inventory_engine)
    collector = FakeCollector(
        SOURCE_CODE, {None: FakeFailure(error_type, "temporary failure")}
    )

    with pytest.raises(SyncExecutionError) as exc_info:
        _run(inventory_engine, collector, decision, clock=FakeClock(NOW))

    assert exc_info.value.error_code == expected_code
    assert _page_error_row(inventory_engine) is None
    status, needs_review, cursor, session_payload, *_ = _sync_state_row(
        inventory_engine
    )
    assert status == "failed"
    assert needs_review == 0
    # The session is preserved for the next scheduled run, but no page error
    # was created.
    assert session_payload is not None


# -- fail-closed and scope boundaries ---------------------------------------------


def test_page_error_recording_survives_finalization_failure(
    inventory_engine, monkeypatch
):
    _enable_source(inventory_engine)
    decision = _decision(inventory_engine)

    def fail_finalization(engine, *, source_id, source_run_id, error_code, diagnostic_context=None):
        raise RuntimeError("simulated finalization failure")

    monkeypatch.setattr(engine_module, "_finalize_failure", fail_finalization)

    with pytest.raises(SyncExecutionError) as exc_info:
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            decision,
            clock=FakeClock(NOW),
        )

    error = exc_info.value
    # The primary error and its finalization failure are unchanged ...
    assert error.error_code == "COLLECTOR_PARSING_ERROR"
    assert isinstance(error.finalization_error, RuntimeError)
    # ... while the page error was committed before finalization ran.
    row = _page_error_row(inventory_engine)
    assert row is not None
    assert row[5] == 1
    assert row[6] == DUE_TEXT


def test_recording_refuses_to_mutate_a_different_pages_row(
    inventory_engine, caplog
):
    source_id = _enable_source(inventory_engine)
    other_session = "other-session"
    other_key = make_page_error_key(other_session, "full_snapshot", 7, "other-cursor")
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, last_error_code, created_at, "
                "updated_at) VALUES (:source_id, :key, :session, "
                "'full_snapshot', 7, 3, '2026-01-09T00:15:00.000000Z', "
                "'SOURCE_RECORD_INVALID', '2026-01-09T00:00:00.000000Z', "
                "'2026-01-09T00:12:00.000000Z')"
            ),
            {"source_id": source_id, "key": other_key, "session": other_session},
        )
    caplog.set_level(logging.WARNING, logger=engine_module.__name__)

    decision = ScheduleDecision(source_id, ScheduleAction.START_INITIAL)
    with pytest.raises(SyncExecutionError) as exc_info:
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            decision,
            clock=FakeClock(NOW),
        )

    # The primary error still propagates unchanged ...
    assert exc_info.value.error_code == "COLLECTOR_PARSING_ERROR"
    # ... the recording failure is logged, and the mismatched row is untouched.
    assert "Page-error recording failed" in caplog.text
    row = _page_error_row(inventory_engine)
    assert tuple(row) == (
        source_id,
        other_key,
        other_session,
        "full_snapshot",
        7,
        3,
        "2026-01-09T00:15:00.000000Z",
        "SOURCE_RECORD_INVALID",
        "2026-01-09T00:00:00.000000Z",
        "2026-01-09T00:12:00.000000Z",
    )


def test_recorder_never_raises_for_a_row_of_another_cursor_of_the_same_session(
    inventory_engine,
):
    source_id = _enable_source(inventory_engine)
    decision = ScheduleDecision(source_id, ScheduleAction.START_INITIAL)
    acquired = _start_source_run(
        inventory_engine,
        SOURCE_CODE,
        max_pages=1,
        decision=decision,
        policy=SyncPolicy(),
        clock=FakeClock(NOW),
    )
    assert acquired.session is not None

    # Same session/phase/window, but a different cursor fingerprint.
    other_key = make_page_error_key(
        acquired.session.session_id,
        acquired.session.phase,
        acquired.session.window_index,
        "different-cursor",
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, last_error_code, created_at, "
                "updated_at) VALUES (:source_id, :key, :session, "
                "'full_snapshot', 0, 1, :retry, 'SOURCE_RECORD_INVALID', "
                ":created, :created)"
            ),
            {
                "source_id": source_id,
                "key": other_key,
                "session": acquired.session.session_id,
                "retry": DUE_TEXT,
                "created": NOW_TEXT,
            },
        )

    # The recorder swallows the mismatch instead of raising; the row stays.
    engine_module._record_scheduled_page_error(
        inventory_engine,
        decision=decision,
        source_id=acquired.source_id,
        source_run_id=acquired.source_run_id,
        source_code=SOURCE_CODE,
        session=acquired.session,
        cursor=None,
        original_error=CollectorParsingError("malformed feed"),
        clock=FakeClock(NOW),
    )

    row = _page_error_row(inventory_engine)
    assert tuple(row)[1] == other_key
    assert row[5] == 1
    assert row[6] == DUE_TEXT


def test_page_error_recording_does_not_apply_to_other_sources(inventory_engine):
    _enable_source(inventory_engine, code="nvd")
    decision = _decision(inventory_engine, code="nvd")
    assert decision.action is ScheduleAction.START_INITIAL

    with pytest.raises(SyncExecutionError) as exc_info:
        _run(
            inventory_engine,
            _parsing_failure_collector(code="nvd"),
            decision,
            clock=FakeClock(NOW),
        )

    assert exc_info.value.error_code == "COLLECTOR_PARSING_ERROR"
    assert _page_error_row(inventory_engine) is None
    assert _page_error_row(inventory_engine, code="nvd") is None


def test_legacy_execution_without_a_decision_never_records_page_errors(
    inventory_engine,
):
    _enable_source(inventory_engine)

    with pytest.raises(SyncExecutionError) as exc_info:
        run_source_sync(inventory_engine, _parsing_failure_collector(), max_pages=1)

    assert exc_info.value.error_code == "COLLECTOR_PARSING_ERROR"
    assert _page_error_row(inventory_engine) is None


# -- application-level end-to-end cycle -------------------------------------------


def _settings(database_path):
    return Settings.from_env({"SECURITY_AGENT_DATABASE_PATH": str(database_path)})


def _mock_http(monkeypatch, handler):
    clients = []
    original_client = httpx.Client

    def factory(_settings):
        client = original_client(transport=httpx.MockTransport(handler))
        clients.append(client)
        return client

    monkeypatch.setattr(application, "create_ubuntu_oval_http_client", factory)
    return clients


def _malformed_content():
    return bz2.compress(b"<oval_definitions>broken")


def _single_definition_feed():
    """One fixed-bound vulnerability definition; a single page, one record."""
    return bz2.compress(
        (
            "<oval_definitions {oval} {linux}>"
            "<generator/>"
            "<definitions>"
            '<definition id="oval:com.ubuntu.resolute:def:100" version="100" class="inventory"/>'
            '<definition id="oval:com.ubuntu.resolute:def:2025000100000000" version="1" class="vulnerability">'
            "<metadata>"
            "<title>Advisory for curl</title>"
            "<affected><platform>Ubuntu 26.04 LTS (resolute)</platform></affected>"
            '<reference source="CVE" ref_id="CVE-2025-12345" '
            'ref_url="https://www.cve.org/CVERecord?id=CVE-2025-12345"/>'
            "<description>curl source package in resolute, might be affected and may need fixing.</description>"
            '<advisory from="security@ubuntu.com">'
            "<severity>medium</severity>"
            "<rights>Copyright Ubuntu</rights>"
            "<public_date>2025-06-15T10:30:00Z</public_date>"
            "<bug>https://launchpad.net/bugs/1</bug>"
            '<cve href="https://ubuntu.com/security/CVE-2025-00001" '
            'priority="medium" public="20250615">CVE-2025-00001</cve>'
            "</advisory>"
            "</metadata>"
            "<criteria>"
            '<extend_definition definition_ref="oval:com.ubuntu.resolute:def:100" '
            'applicability_check="true"/>'
            '<criterion test_ref="oval:com.ubuntu.resolute:t:1" '
            'comment="curl source package in resolute, might be affected."/>'
            "</criteria>"
            "</definition>"
            "</definitions>"
            "<tests>"
            '<linux:dpkginfo_test id="oval:com.ubuntu.resolute:t:1" version="1" '
            'check="at least one" check_existence="at_least_one_exists">'
            '<linux:object object_ref="oval:com.ubuntu.resolute:o:1"/>'
            '<linux:state state_ref="oval:com.ubuntu.resolute:s:1"/>'
            "</linux:dpkginfo_test>"
            "</tests>"
            "<objects>"
            '<linux:dpkginfo_object id="oval:com.ubuntu.resolute:o:1" version="1">'
            '<linux:name var_ref="oval:com.ubuntu.resolute:v:1" '
            'var_check="at least one"/>'
            "</linux:dpkginfo_object>"
            "</objects>"
            "<states>"
            '<linux:dpkginfo_state id="oval:com.ubuntu.resolute:s:1" version="1">'
            '<linux:evr datatype="debian_evr_string" operation="less than">'
            "1:2.39-0ubuntu8.2"
            "</linux:evr>"
            "</linux:dpkginfo_state>"
            "</states>"
            "<variables>"
            '<constant_variable id="oval:com.ubuntu.resolute:v:1" version="1" datatype="string">'
            "<value>curl</value>"
            "</constant_variable>"
            "</variables>"
            "</oval_definitions>".format(oval=_OVAL_NS_DECL, linux=_LINUX_NS_DECL)
        ).encode()
    )


def test_ubuntu_oval_full_snapshot_page_error_lifecycle_end_to_end(
    inventory_database, inventory_engine, monkeypatch
):
    _enable_source(inventory_engine)
    clock = FakeClock(NOW)
    monkeypatch.setattr(application, "SystemClock", lambda: clock)

    # Run 1: the feed is malformed; the scheduled full_snapshot session fails
    # on its first page and the page error enters its 15-minute cooldown.
    clients = _mock_http(
        monkeypatch, lambda _request: httpx.Response(200, content=_malformed_content())
    )
    settings = _settings(inventory_database)
    with pytest.raises(SyncExecutionError) as exc_info:
        application.run_ubuntu_oval_sync(settings)
    assert exc_info.value.error_code == "COLLECTOR_PARSING_ERROR"

    row = _page_error_row(inventory_engine)
    assert row is not None
    assert row[3] == "full_snapshot"
    assert row[5] == 1
    assert row[6] == DUE_TEXT

    # Run 2: before the cooldown expires the scheduler returns NOT_DUE and no
    # HTTP client is even created.
    clients_before = len(clients)
    second = application.run_ubuntu_oval_sync(settings)
    assert second.decision.action is ScheduleAction.NOT_DUE
    assert second.decision.reason == "waiting_for_page_retry"
    assert second.sync_result is None
    assert len(clients) == clients_before
    assert _page_error_row(inventory_engine) == row

    # Run 3: once due, the exact page is retried with a valid feed; the
    # success deletes the page-error row and finalizes the snapshot.
    clock.advance_wall(15 * 60)
    clients = _mock_http(
        monkeypatch, lambda _request: httpx.Response(200, content=_single_definition_feed())
    )
    third = application.run_ubuntu_oval_sync(settings)

    assert third.decision.action is ScheduleAction.RETRY_PAGE
    assert third.decision.page_error_key == row[1]
    assert third.sync_result is not None
    assert third.sync_result.status == "succeeded"
    assert third.sync_result.session_pending is False
    assert third.sync_result.records_received == 1

    assert _page_error_row(inventory_engine) is None
    with inventory_engine.connect() as connection:
        stored = connection.execute(
            text(
                "SELECT status, needs_review, cursor, active_sync_session, "
                "last_success_at FROM source_sync_state "
                "WHERE source_id = :source_id"
            ),
            {"source_id": _source_id(inventory_engine)},
        ).one()
    assert stored[0] == "succeeded"
    assert stored[1] == 0
    assert stored[2] is None
    assert stored[3] is None
    assert stored[4] is not None

    with inventory_engine.connect() as connection:
        records = connection.execute(
            text(
                "SELECT record.external_record_id FROM source_record record "
                "JOIN source_record_revision revision "
                "ON revision.source_record_id = record.id "
                "WHERE record.source_id = :source_id",
            ),
            {"source_id": _source_id(inventory_engine)},
        ).all()
    assert [item[0] for item in records] == [
        "oval:com.ubuntu.resolute:def:2025000100000000"
    ]


def test_ubuntu_oval_second_failure_blocks_with_needs_review(
    inventory_database, inventory_engine, monkeypatch
):
    _enable_source(inventory_engine)
    clock = FakeClock(NOW)
    monkeypatch.setattr(application, "SystemClock", lambda: clock)

    # Run 1: malformed feed records the first failure.
    _mock_http(
        monkeypatch, lambda _request: httpx.Response(200, content=_malformed_content())
    )
    settings = _settings(inventory_database)
    with pytest.raises(SyncExecutionError) as exc_info:
        application.run_ubuntu_oval_sync(settings)
    assert exc_info.value.error_code == "COLLECTOR_PARSING_ERROR"
    first_row = _page_error_row(inventory_engine)
    assert first_row is not None
    assert first_row[5] == 1

    # Run 2: at the retry time the same page fails again.
    clock.advance_wall(15 * 60)
    with pytest.raises(SyncExecutionError) as exc_info:
        application.run_ubuntu_oval_sync(settings)
    assert exc_info.value.error_code == "COLLECTOR_PARSING_ERROR"

    second_row = _page_error_row(inventory_engine)
    assert second_row is not None
    assert second_row[1] == first_row[1]
    assert second_row[5] == 2
    # The existing next_retry_at is untouched by the second failure.
    assert second_row[6] == DUE_TEXT
    assert second_row[8] == first_row[8]

    with inventory_engine.connect() as connection:
        needs_review = connection.execute(
            text(
                "SELECT needs_review FROM source_sync_state "
                "WHERE source_id = :source_id"
            ),
            {"source_id": _source_id(inventory_engine)},
        ).scalar_one()
    assert needs_review == 1

    # Run 3: needs_review blocks the source until manual recovery.
    third = application.run_ubuntu_oval_sync(settings)
    assert third.decision.action is ScheduleAction.NEEDS_REVIEW
    assert third.decision.reason == "operator_review_required"
    assert third.sync_result is None