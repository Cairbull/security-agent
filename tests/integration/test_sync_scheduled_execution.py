from dataclasses import replace
from datetime import datetime, timedelta, timezone
import logging

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from security_agent.collectors.context import SyncContext
from security_agent.collectors.contracts import CollectorPage, RawSourceRecord
from security_agent.collectors.errors import (
    CollectorNetworkError,
    CollectorTimeoutError,
)
from security_agent.collectors.fake import FakeCollector
from security_agent.sources.models import Source, SourceRun, SourceSyncState
from security_agent.sync.clock import FakeClock
from security_agent.sync.errors import (
    SyncNeedsReviewError,
    SyncExecutionError,
    SyncLeaseLostError,
    SyncSourceDisabledError,
    SyncStaleDecisionError,
    SyncStateConsistencyError,
)
from security_agent.sync.engine import run_source_sync
from security_agent.sync import engine as engine_module
from security_agent.sync.policy import SyncPolicy
from security_agent.sync.policy import NetworkPolicy
from security_agent.sync.page_errors import make_page_error_key
from security_agent.sync.scheduler import SyncScheduler
from security_agent.sync.scheduler_models import ScheduleAction, ScheduleDecision
from security_agent.sync.scheduler_repository import SqliteSchedulerRepository
from security_agent.sync.session_state import (
    ActiveSyncSession,
    SESSION_FORMAT_VERSION,
    deserialize_active_sync_session,
    serialize_active_sync_session,
)
from security_agent.sync.sleeper import FakeSleeper


NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)


def _enable_nvd(engine):
    with engine.begin() as connection:
        connection.execute(text("UPDATE source SET enabled = 1 WHERE code = 'nvd'"))
        return connection.execute(
            select(Source.id).where(Source.code == "nvd")
        ).scalar_one()


def _active_session():
    return ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id="session-1",
        mode="initial",
        phase="initial_history",
        window_index=0,
        window_start=NOW - timedelta(days=10),
        window_end=NOW,
        created_at=NOW - timedelta(days=10),
        historical_start=NOW - timedelta(days=10),
        history_upper_bound=NOW,
    )


def _final_history_session(*, created_at=NOW - timedelta(days=10)):
    history_start = created_at - timedelta(days=20)
    return ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id="initial-history-final-window",
        mode="initial",
        phase="initial_history",
        window_index=3,
        window_start=history_start,
        window_end=NOW,
        created_at=created_at,
        historical_start=history_start,
        history_upper_bound=NOW,
    )


def _save_session(engine, source_id, session=None):
    session = session or _active_session()
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET active_sync_session = :session, "
                "data_watermark = NULL WHERE source_id = :source_id"
            ),
            {
                "session": serialize_active_sync_session(session),
                "source_id": source_id,
            },
        )
    return session


def _collector(calls=None, callback=None, context_callback=None):
    class Collector(FakeCollector):
        def fetch_page(self, cursor=None, context=None):
            if calls is not None:
                calls.append(cursor)
            if context_callback is not None:
                context_callback(cursor, context)
            if callback is not None:
                return callback(cursor)
            return super().fetch_page(cursor, context)

    return Collector("nvd", {None: CollectorPage((), None, False)})


def _read_sync_state(engine, source_id):
    with engine.connect() as connection:
        return connection.execute(
            select(SourceSyncState).where(SourceSyncState.source_id == source_id)
        ).one()


def _read_run(engine, run_id):
    with engine.connect() as connection:
        return connection.execute(
            select(SourceRun).where(SourceRun.id == run_id)
        ).one()


def _assert_bounded_success(engine, source_id, result, *, expected_cursor):
    assert result.status == "succeeded"
    assert result.next_cursor == expected_cursor
    assert result.more_pages is (expected_cursor is not None)
    assert result.session_pending is True
    run = _read_run(engine, result.source_run_id)
    state = _read_sync_state(engine, source_id)
    assert run.status == "succeeded"
    assert run.error_code is None
    assert run.finished_at is not None
    assert state.status == "succeeded"
    assert state.consecutive_failures == 0
    assert state.last_error_code is None
    assert state.active_run_id is None
    assert state.lease_expires_at is None
    assert state.last_success_at is None
    assert state.active_sync_session is not None
    assert state.cursor == expected_cursor


@pytest.mark.parametrize(
    "action,updates",
    [
        (ScheduleAction.START_INITIAL, {}),
        (
            ScheduleAction.START_INCREMENTAL,
            {
                "data_watermark": "2026-01-09T00:00:00.000000Z",
                "last_initial_completed_at": "2026-01-09T22:59:59.000000Z",
            },
        ),
        (
            ScheduleAction.START_RECONCILIATION,
            {
                "data_watermark": "2025-12-01T00:00:00.000000Z",
                "last_initial_completed_at": "2025-12-01T00:00:00.000000Z",
                "last_incremental_completed_at": "2026-01-10T00:00:00.000000Z",
                "last_reconciliation_completed_at": "2026-01-06T00:00:00.000000Z",
            },
        ),
    ],
)
def test_current_start_actions_are_accepted(inventory_engine, action, updates):
    source_id = _enable_nvd(inventory_engine)
    if updates:
        assignments = ", ".join("{} = :{}".format(key, key) for key in updates)
        with inventory_engine.begin() as connection:
            connection.execute(
                text("UPDATE source_sync_state SET {} WHERE source_id = :id".format(assignments)),
                {**updates, "id": source_id},
            )
    result = run_source_sync(
        inventory_engine,
        _collector(),
        decision=ScheduleDecision(source_id, action),
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=1),
        ),
        clock=FakeClock(NOW),
    )
    assert result.status == "succeeded"


@pytest.mark.parametrize("reject_diagnostic_write", [False, True])
def test_source_record_invalid_persists_allowlisted_diagnostic_and_preserves_session(
    inventory_engine, reject_diagnostic_write, caplog
):
    source_id = _enable_nvd(inventory_engine)
    caplog.set_level(logging.WARNING, logger=engine_module.__name__)
    if reject_diagnostic_write:
        with inventory_engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE TRIGGER reject_diagnostic_context "
                "BEFORE UPDATE OF diagnostic_context ON source_run "
                "BEGIN SELECT RAISE(ABORT, "
                "'injected diagnostic failure: SENSITIVE_TEST_MARKER'); END"
            )

    def invalid_record_page(cursor):
        return CollectorPage(
            (RawSourceRecord("CVE-2026-1234", {"value": object()}),), None, False
        )

    with pytest.raises(SyncExecutionError) as error_info:
        run_source_sync(
            inventory_engine,
            _collector(callback=invalid_record_page),
            decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
            sleeper=FakeSleeper(),
        )

    error = error_info.value
    assert error.error_code == "SOURCE_RECORD_INVALID"
    diagnostic = error.diagnostic_context
    assert diagnostic is not None
    assert diagnostic.external_record_id == "CVE-2026-1234"
    assert diagnostic.category == "payload_json_serialization_failed"
    assert diagnostic.payload_size_bytes is None
    assert diagnostic.phase == "initial_history"
    assert diagnostic.window_index == 0

    with inventory_engine.connect() as connection:
        run = connection.execute(
            select(
                SourceRun.status,
                SourceRun.error_code,
                SourceRun.diagnostic_context,
            ).where(SourceRun.id == error.source_run_id)
        ).one()
        state = connection.execute(
            select(
                SourceSyncState.status,
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
                SourceSyncState.last_error_code,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
        assert connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :source_id"),
            {"source_id": source_id},
        ).all() == []
        assert connection.execute(
            text("SELECT id FROM source_record_revision WHERE source_id = :source_id"),
            {"source_id": source_id},
        ).all() == []

    assert run.status == "failed"
    assert run.error_code == "SOURCE_RECORD_INVALID"
    if reject_diagnostic_write:
        assert run.diagnostic_context is None
        warning_messages = [
            record.getMessage()
            for record in caplog.records
            if record.name == engine_module.__name__
            and record.levelno == logging.WARNING
        ]
        assert len(warning_messages) == 1
        message = warning_messages[0]
        assert "SOURCE_RECORD_INVALID" in message
        assert "source_run_id={}".format(error.source_run_id) in message
        assert "error_type=IntegrityError" in message
        assert "SENSITIVE_TEST_MARKER" not in message
        log_record = next(
            record
            for record in caplog.records
            if record.name == engine_module.__name__
            and record.levelno == logging.WARNING
        )
        assert log_record.exc_info is None
        assert log_record.stack_info is None
    else:
        assert not [
            record
            for record in caplog.records
            if record.name == engine_module.__name__
            and record.levelno >= logging.WARNING
        ]
        from security_agent.sync.errors import RecordValidationDiagnostic

        assert RecordValidationDiagnostic.from_json(run.diagnostic_context) == diagnostic
    assert state.status == "failed"
    assert state.active_sync_session is not None
    assert state.cursor is None
    assert state.active_run_id is None
    assert state.lease_expires_at is None
    assert state.last_error_code == "SOURCE_RECORD_INVALID"


@pytest.mark.parametrize(
    ("invalid_field", "expected_category"),
    [
        ("payload", "payload_json_duplicate_keys"),
        ("source_url", "source_url_invalid"),
    ],
)
def test_record_store_validation_flows_to_persisted_source_run_diagnostic(
    inventory_engine, invalid_field, expected_category
):
    source_id = _enable_nvd(inventory_engine)
    if invalid_field == "payload":
        payload = {1: "first value", "1": "second value"}
        record = RawSourceRecord("CVE-2026-1234", payload)
        expected_size = len(b'{"1":"first value","1":"second value"}')
    else:
        record = RawSourceRecord(
            "CVE-2026-1234",
            {"value": "valid JSON"},
            source_url="https://example.invalid/advisory",
        )
        # RawSourceRecord rejects blank URLs, so mutate after construction to
        # exercise Record Store's independent validation through the Engine.
        object.__setattr__(record, "source_url", " ")
        expected_size = len(b'{"value":"valid JSON"}')

    with pytest.raises(SyncExecutionError) as error_info:
        run_source_sync(
            inventory_engine,
            _collector(
                callback=lambda cursor: CollectorPage((record,), None, False)
            ),
            decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
            sleeper=FakeSleeper(),
        )

    error = error_info.value
    diagnostic = error.diagnostic_context
    assert error.error_code == "SOURCE_RECORD_INVALID"
    assert diagnostic is not None
    assert diagnostic.external_record_id == "CVE-2026-1234"
    assert diagnostic.category == expected_category
    assert diagnostic.payload_size_bytes == expected_size
    assert diagnostic.phase == "initial_history"
    assert diagnostic.window_index == 0

    with inventory_engine.connect() as connection:
        run = connection.execute(
            select(
                SourceRun.status,
                SourceRun.error_code,
                SourceRun.diagnostic_context,
                SourceRun.records_received,
                SourceRun.records_processed,
            ).where(SourceRun.id == error.source_run_id)
        ).one()
        state = connection.execute(
            select(
                SourceSyncState.status,
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
                SourceSyncState.last_error_code,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
        records = connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :source_id"),
            {"source_id": source_id},
        ).all()
        revisions = connection.execute(
            text(
                "SELECT id FROM source_record_revision WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        ).all()

    assert run.status == "failed"
    assert run.error_code == "SOURCE_RECORD_INVALID"
    assert run.records_received == 0 and run.records_processed == 0
    from security_agent.sync.errors import RecordValidationDiagnostic

    assert RecordValidationDiagnostic.from_json(run.diagnostic_context) == diagnostic
    assert state.status == "failed"
    assert state.active_sync_session is not None
    assert state.cursor is None
    assert state.active_run_id is None and state.lease_expires_at is None
    assert state.last_error_code == "SOURCE_RECORD_INVALID"
    assert records == [] and revisions == []


def test_scheduled_fetch_uses_bounded_retry_policy_and_sleeper(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    calls = []

    def fail_twice_then_succeed(cursor):
        calls.append(cursor)
        if len(calls) < 3:
            raise CollectorNetworkError("temporary network issue")
        return CollectorPage((), None, False)

    collector = _collector(callback=fail_twice_then_succeed)
    sleeper = FakeSleeper()
    policy = replace(
        SyncPolicy(),
        network=NetworkPolicy(),
        execution=replace(SyncPolicy().execution, max_pages_per_run=1),
    )
    result = run_source_sync(
        inventory_engine,
        collector,
        decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
        policy=policy,
        clock=FakeClock(NOW),
        sleeper=sleeper,
    )

    assert result.status == "succeeded"
    assert calls == [None, None, None]
    assert sleeper.requested_sleeps == [10.0, 30.0]


def test_fetch_that_returns_after_deadline_is_not_persisted(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    clock = FakeClock(NOW)
    observed = {}

    def slow_page(cursor):
        with inventory_engine.connect() as connection:
            observed["session"] = connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
            observed["cursor"] = connection.execute(
                select(SourceSyncState.cursor).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        clock.advance_monotonic(301)
        return CollectorPage((RawSourceRecord("late", {"v": 1}),), None, False)

    result = run_source_sync(
        inventory_engine,
        _collector(callback=slow_page),
        decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
        policy=SyncPolicy(),
        clock=clock,
        sleeper=FakeSleeper(),
    )

    _assert_bounded_success(
        inventory_engine, source_id, result, expected_cursor=None
    )
    assert result.records_received == 0
    assert result.records_processed == 0
    assert result.records_created == 0
    assert result.records_updated == 0
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).all() == []
    state = _read_sync_state(inventory_engine, source_id)
    assert state.active_sync_session == observed["session"]
    assert state.cursor == observed["cursor"] is None
    run = _read_run(inventory_engine, result.source_run_id)
    assert (
        run.records_received,
        run.records_processed,
        run.records_created,
        run.records_updated,
    ) == (0, 0, 0, 0)


def test_deadline_is_rechecked_after_pre_fetch_validation(inventory_engine, monkeypatch):
    import security_agent.sync.engine as sync_engine

    source_id = _enable_nvd(inventory_engine)
    clock = FakeClock(NOW)
    original_check = sync_engine._assert_fetch_allowed

    def slow_check(*args, **kwargs):
        original_check(*args, **kwargs)
        clock.advance_monotonic(301)

    monkeypatch.setattr(sync_engine, "_assert_fetch_allowed", slow_check)
    calls = []
    result = run_source_sync(
        inventory_engine,
        _collector(calls),
        decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
        policy=SyncPolicy(),
        clock=clock,
        sleeper=FakeSleeper(),
    )

    assert calls == []
    _assert_bounded_success(
        inventory_engine, source_id, result, expected_cursor=None
    )
    state = _read_sync_state(inventory_engine, source_id)
    session = deserialize_active_sync_session(state.active_sync_session)
    assert session.mode == "initial"
    assert session.phase == "initial_history"
    assert session.window_index == 0
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).all() == []


def test_deadline_after_page_persistence_stops_before_next_fetch(
    inventory_engine, monkeypatch
):
    import security_agent.sync.engine as sync_engine

    source_id = _enable_nvd(inventory_engine)
    clock = FakeClock(NOW)
    original_persist = sync_engine._persist_page

    def persist_then_overrun(*args, **kwargs):
        result = original_persist(*args, **kwargs)
        clock.advance_monotonic(301)
        return result

    monkeypatch.setattr(sync_engine, "_persist_page", persist_then_overrun)
    calls = []
    result = run_source_sync(
        inventory_engine,
        _collector(calls, lambda cursor: CollectorPage((), "next", True)),
        decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=2),
        ),
        clock=clock,
        sleeper=FakeSleeper(),
    )

    assert calls == [None]
    _assert_bounded_success(
        inventory_engine, source_id, result, expected_cursor="next"
    )
    state = _read_sync_state(inventory_engine, source_id)
    assert state.cursor == "next"
    assert state.active_sync_session is not None


def test_budget_exhausted_before_first_fetch_is_bounded_success(
    inventory_engine, monkeypatch
):
    source_id = _enable_nvd(inventory_engine)
    clock = FakeClock(NOW)
    observed = {}
    original_start = engine_module._start_source_run

    def start_then_overrun(*args, **kwargs):
        acquired = original_start(*args, **kwargs)
        observed["acquired"] = acquired
        clock.advance_monotonic(301)
        return acquired

    monkeypatch.setattr(engine_module, "_start_source_run", start_then_overrun)
    calls = []
    sleeper = FakeSleeper()
    result = run_source_sync(
        inventory_engine,
        _collector(calls),
        decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
        policy=SyncPolicy(),
        clock=clock,
        sleeper=sleeper,
    )

    assert calls == []
    assert sleeper.requested_sleeps == []
    _assert_bounded_success(
        inventory_engine, source_id, result, expected_cursor=None
    )
    assert result.records_received == 0
    state = _read_sync_state(inventory_engine, source_id)
    assert state.active_sync_session == serialize_active_sync_session(
        observed["acquired"].session
    )
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).all() == []


@pytest.mark.parametrize("advance_seconds", [301, 295])
def test_retry_that_cannot_fit_in_run_budget_is_bounded_success(
    inventory_engine, advance_seconds
):
    source_id = _enable_nvd(inventory_engine)
    clock = FakeClock(NOW)
    calls = []

    def fail_page(cursor):
        clock.advance_monotonic(advance_seconds)
        raise CollectorNetworkError("temporary network issue")

    sleeper = FakeSleeper()
    result = run_source_sync(
        inventory_engine,
        _collector(calls, callback=fail_page),
        decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
        policy=SyncPolicy(),
        clock=clock,
        sleeper=sleeper,
    )

    assert calls == [None]
    assert sleeper.requested_sleeps == []
    _assert_bounded_success(
        inventory_engine, source_id, result, expected_cursor=None
    )
    state = _read_sync_state(inventory_engine, source_id)
    assert state.active_sync_session is not None


def test_retryable_error_past_deadline_on_final_attempt_is_bounded_success(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    clock = FakeClock(NOW)
    calls = []

    def fail_page(cursor):
        calls.append(cursor)
        if len(calls) == 3:
            clock.advance_monotonic(305)
        raise CollectorNetworkError("temporary network issue")

    sleeper = FakeSleeper()
    result = run_source_sync(
        inventory_engine,
        _collector(callback=fail_page),
        decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
        policy=SyncPolicy(),
        clock=clock,
        sleeper=sleeper,
    )

    assert calls == [None, None, None]
    assert sleeper.requested_sleeps == [10.0, 30.0]
    _assert_bounded_success(
        inventory_engine, source_id, result, expected_cursor=None
    )
    state = _read_sync_state(inventory_engine, source_id)
    assert state.active_sync_session is not None


def test_genuine_collector_timeout_within_budget_still_fails(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    clock = FakeClock(NOW)
    calls = []
    observed = {}

    def timeout_page(cursor):
        if not observed:
            with inventory_engine.connect() as connection:
                observed["session"] = connection.execute(
                    select(SourceSyncState.active_sync_session).where(
                        SourceSyncState.source_id == source_id
                    )
                ).scalar_one()
                observed["cursor"] = connection.execute(
                    select(SourceSyncState.cursor).where(
                        SourceSyncState.source_id == source_id
                    )
                ).scalar_one()
        calls.append(cursor)
        raise CollectorTimeoutError("collector timed out")

    sleeper = FakeSleeper()
    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(
            inventory_engine,
            _collector(callback=timeout_page),
            decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
            policy=SyncPolicy(),
            clock=clock,
            sleeper=sleeper,
        )

    assert error.value.error_code == "COLLECTOR_TIMEOUT_ERROR"
    assert calls == [None, None, None]
    assert sleeper.requested_sleeps == [10.0, 30.0]
    run = _read_run(inventory_engine, error.value.source_run_id)
    state = _read_sync_state(inventory_engine, source_id)
    assert run.status == "failed"
    assert run.error_code == "COLLECTOR_TIMEOUT_ERROR"
    assert run.finished_at is not None
    assert (
        run.records_received,
        run.records_processed,
        run.records_created,
        run.records_updated,
    ) == (0, 0, 0, 0)
    assert state.status == "failed"
    assert state.last_error_code == "COLLECTOR_TIMEOUT_ERROR"
    assert state.consecutive_failures == 1
    assert state.active_run_id is None
    assert state.lease_expires_at is None
    assert state.active_sync_session == observed["session"]
    assert state.cursor == observed["cursor"] is None
    assert state.last_success_at is None
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).all() == []


def test_initial_history_bounded_stop_preserves_cursor_and_resumes(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    historical_start = NOW - timedelta(days=300)
    window_start = historical_start + timedelta(days=240)
    window_end = window_start + timedelta(days=10)
    session = ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id="resume-initial-history",
        mode="initial",
        phase="initial_history",
        window_index=24,
        window_start=window_start,
        window_end=window_end,
        created_at=NOW,
        historical_start=historical_start,
        history_upper_bound=NOW,
    )
    _save_session(inventory_engine, source_id, session)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET cursor = 'saved-cursor' "
                "WHERE source_id = :id"
            ),
            {"id": source_id},
        )
    saved_payload = serialize_active_sync_session(session)
    bounded_policy = replace(
        SyncPolicy(),
        execution=replace(SyncPolicy().execution, max_pages_per_run=1),
    )
    clock = FakeClock(NOW)
    first_calls = []

    def overrun(cursor):
        first_calls.append(cursor)
        clock.advance_monotonic(301)
        return CollectorPage(
            (RawSourceRecord("late-record", {"v": 1}),), None, False
        )

    first = run_source_sync(
        inventory_engine,
        _collector(callback=overrun),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.CONTINUE_SESSION,
            session_id=session.session_id,
        ),
        policy=bounded_policy,
        clock=clock,
        sleeper=FakeSleeper(),
    )

    assert first_calls == ["saved-cursor"]
    _assert_bounded_success(
        inventory_engine, source_id, first, expected_cursor="saved-cursor"
    )
    assert first.records_received == 0
    state = _read_sync_state(inventory_engine, source_id)
    assert state.active_sync_session == saved_payload
    assert state.cursor == "saved-cursor"
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).all() == []

    second_calls = []
    contexts = []
    second = run_source_sync(
        inventory_engine,
        _collector(
            callback=lambda cursor: (
                second_calls.append(cursor) or CollectorPage((), None, False)
            ),
            context_callback=lambda cursor, context: contexts.append(
                (cursor, context)
            ),
        ),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.CONTINUE_SESSION,
            session_id=session.session_id,
        ),
        policy=bounded_policy,
        clock=FakeClock(NOW),
        sleeper=FakeSleeper(),
    )

    assert second_calls == ["saved-cursor"]
    assert len(contexts) == 1
    assert contexts[0][0] == "saved-cursor"
    context = contexts[0][1]
    assert context.phase == "initial_history"
    assert context.window_index == 24
    assert context.window_start == window_start
    assert context.window_end == window_end
    _assert_bounded_success(
        inventory_engine, source_id, second, expected_cursor=None
    )
    state = _read_sync_state(inventory_engine, source_id)
    saved = deserialize_active_sync_session(state.active_sync_session)
    assert saved.session_id == session.session_id
    assert saved.phase == "initial_history"
    assert saved.window_index == 25
    assert saved.window_start == window_end
    assert saved.window_end == window_end + timedelta(days=10)
    assert state.cursor is None


@pytest.mark.parametrize(
    "action,updates",
    [
        (ScheduleAction.START_INITIAL, {"data_watermark": "2026-01-09T00:00:00Z"}),
        (
            ScheduleAction.START_INCREMENTAL,
            {
                "data_watermark": "2026-01-09T00:00:00Z",
                "last_initial_completed_at": "2026-01-09T23:30:00Z",
            },
        ),
        (
            ScheduleAction.START_RECONCILIATION,
            {
                "data_watermark": "2026-01-09T00:00:00Z",
                "last_initial_completed_at": "2026-01-09T00:00:00Z",
                "last_incremental_completed_at": "2026-01-10T00:00:00Z",
                "last_reconciliation_completed_at": "2026-01-09T00:00:00Z",
            },
        ),
    ],
)
def test_stale_start_is_rejected_without_run_or_collector_call(
    inventory_engine, action, updates
):
    source_id = _enable_nvd(inventory_engine)
    assignments = ", ".join("{} = :{}".format(key, key) for key in updates)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source_sync_state SET {} WHERE source_id = :id".format(assignments)),
            {**updates, "id": source_id},
        )
    calls = []

    with pytest.raises(SyncStaleDecisionError):
        run_source_sync(
            inventory_engine,
            _collector(calls),
            decision=ScheduleDecision(source_id, action),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )

    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []
        state = connection.execute(
            select(SourceSyncState.cursor, SourceSyncState.active_run_id).where(
                SourceSyncState.source_id == source_id
            )
        ).one()
    assert calls == []
    assert state == (None, None)


def test_start_initial_is_stale_when_another_process_created_session(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    _save_session(inventory_engine, source_id)
    calls = []
    with pytest.raises(SyncStaleDecisionError):
        run_source_sync(
            inventory_engine,
            _collector(calls),
            decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )
    assert calls == []
    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []


def test_needs_review_at_acquisition_uses_controlled_error_without_run(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source_sync_state SET needs_review = 1 WHERE source_id = :id"),
            {"id": source_id},
        )
    calls = []
    with pytest.raises(SyncNeedsReviewError):
        run_source_sync(
            inventory_engine,
            _collector(calls),
            decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )
    assert calls == []
    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []


def test_legacy_entrypoint_checks_needs_review_before_run_creation(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source_sync_state SET needs_review = 1 WHERE source_id = :id"),
            {"id": source_id},
        )
    calls = []
    with pytest.raises(SyncNeedsReviewError):
        run_source_sync(
            inventory_engine,
            _collector(calls),
            max_pages=2,
        )
    assert calls == []
    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []


def test_needs_review_does_not_block_legacy_run_for_other_sources(inventory_engine):
    with inventory_engine.begin() as connection:
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = 'cisa_kev'")
        ).scalar_one()
        connection.execute(
            text("UPDATE source SET enabled = 1 WHERE id = :id"), {"id": source_id}
        )
        connection.execute(
            text(
                "UPDATE source_sync_state SET needs_review = 1 WHERE source_id = :id"
            ),
            {"id": source_id},
        )
    collector = FakeCollector("cisa_kev", {None: CollectorPage((), None, False)})

    result = run_source_sync(inventory_engine, collector, max_pages=1)

    assert result.status == "succeeded"


def test_needs_review_blocks_expired_lease_takeover(inventory_engine):
    from security_agent.sync.lease import _start_source_run

    source_id = _enable_nvd(inventory_engine)
    old = _start_source_run(inventory_engine, "nvd", max_pages=1)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET needs_review = 1, lease_expires_at = "
                "'2000-01-01T00:00:00.000000Z' WHERE source_id = :id"
            ),
            {"id": source_id},
        )
    with pytest.raises(SyncNeedsReviewError):
        run_source_sync(
            inventory_engine,
            _collector(),
            max_pages=1,
        )
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceRun.status, SourceRun.finished_at).where(
                SourceRun.id == old.source_run_id
            )
        ).one() == ("running", None)


def test_continue_session_checks_current_session_id(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    _save_session(inventory_engine, source_id)
    calls = []

    with pytest.raises(SyncStaleDecisionError):
        run_source_sync(
            inventory_engine,
            _collector(calls),
            decision=ScheduleDecision(
                source_id, ScheduleAction.CONTINUE_SESSION, session_id="old-session"
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )
    assert calls == []
    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []


def test_continue_session_with_current_id_is_accepted(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    result = run_source_sync(
        inventory_engine,
        _collector(),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.CONTINUE_SESSION,
            session_id=session.session_id,
        ),
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=1),
        ),
        clock=FakeClock(NOW),
    )
    assert result.status == "succeeded"


def test_start_initial_persists_fixed_session_before_first_fetch(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    observed = {}
    contexts = []

    def inspect_state_before_fetch(cursor):
        with inventory_engine.connect() as connection:
            observed["state"] = connection.execute(
                select(
                    SourceSyncState.active_sync_session,
                    SourceSyncState.cursor,
                    SourceSyncState.active_run_id,
                    SourceSyncState.lease_expires_at,
                ).where(SourceSyncState.source_id == source_id)
            ).one()
        observed["cursor"] = cursor
        return CollectorPage((), "page-2", True)

    def check_context(cursor, context):
        assert cursor is None
        assert isinstance(context, SyncContext)
        assert context.mode == "initial"
        assert context.phase == "initial_history"
        assert context.session_id
        assert context.window_index == 0
        assert context.window_start == datetime(1999, 1, 1, tzinfo=timezone.utc)
        assert context.window_end == datetime(1999, 5, 1, tzinfo=timezone.utc)
        assert context.historical_start == datetime(
            1999, 1, 1, tzinfo=timezone.utc
        )
        assert context.initial_session_started_at == NOW
        for value in (
            context.window_start,
            context.window_end,
            context.historical_start,
            context.initial_session_started_at,
        ):
            if value is not None:
                assert value.utcoffset() == timezone.utc.utcoffset(None)
        assert not hasattr(context, "engine")
        assert not hasattr(context, "connection")
        assert not hasattr(context, "source_sync_state")
        contexts.append(context)

    result = run_source_sync(
        inventory_engine,
        _collector(
            callback=inspect_state_before_fetch,
            context_callback=check_context,
        ),
        decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=1),
        ),
        clock=FakeClock(NOW),
    )

    persisted, cursor, active_run_id, lease_expires_at = observed["state"]
    session = deserialize_active_sync_session(persisted)
    assert result.status == "succeeded"
    assert observed["cursor"] is None
    assert cursor is None
    assert active_run_id is not None
    assert lease_expires_at is not None
    assert session.mode == "initial"
    assert session.phase == "initial_history"
    assert session.historical_start == datetime(1999, 1, 1, tzinfo=timezone.utc)
    assert session.created_at == NOW
    assert session.history_upper_bound == NOW
    assert session.window_start == session.historical_start
    assert session.window_end <= session.history_upper_bound
    assert len(contexts) == 1


@pytest.mark.parametrize(
    "action,updates,expected_mode",
    [
        (
            ScheduleAction.START_INCREMENTAL,
            {
                "data_watermark": "2026-01-08T00:00:00.000000Z",
                "last_initial_completed_at": "2026-01-08T00:00:00.000000Z",
            },
            "incremental",
        ),
        (
            ScheduleAction.START_RECONCILIATION,
            {
                "data_watermark": "2025-12-01T00:00:00.000000Z",
                "last_initial_completed_at": "2025-12-01T00:00:00.000000Z",
                "last_incremental_completed_at": "2026-01-10T00:00:00.000000Z",
                "last_reconciliation_upper_bound": "2025-11-20T00:00:00.000000Z",
                "last_reconciliation_completed_at": "2025-11-20T00:00:00.000000Z",
            },
            "reconciliation",
        ),
    ],
)
def test_new_scheduled_mode_persists_its_fixed_plan(
    inventory_engine, action, updates, expected_mode
):
    source_id = _enable_nvd(inventory_engine)
    with inventory_engine.begin() as connection:
        assignments = ", ".join("{} = :{}".format(name, name) for name in updates)
        connection.execute(
            text(
                "UPDATE source_sync_state SET {} WHERE source_id = :source_id".format(
                    assignments
                )
            ),
            {**updates, "source_id": source_id},
        )

    contexts = []

    def check_context(cursor, context):
        assert isinstance(context, SyncContext)
        assert context.mode == expected_mode
        assert context.phase == expected_mode
        assert context.session_id
        assert context.window_index == 0
        assert context.window_start < context.window_end
        contexts.append(context)

    run_source_sync(
        inventory_engine,
        _collector(context_callback=check_context),
        decision=ScheduleDecision(source_id, action),
        policy=replace(
            SyncPolicy(),
            window=replace(SyncPolicy().window, max_window_days=3),
            execution=replace(SyncPolicy().execution, max_pages_per_run=1),
        ),
        clock=FakeClock(NOW),
    )

    with inventory_engine.connect() as connection:
        payload = connection.execute(
            select(SourceSyncState.active_sync_session).where(
                SourceSyncState.source_id == source_id
            )
        ).scalar_one()
    session = deserialize_active_sync_session(payload)
    assert len(contexts) == 1
    assert contexts[0].session_id == session.session_id
    assert session.mode == expected_mode
    assert session.created_at == NOW
    assert session.window_index == 1
    assert session.window_start == contexts[0].window_end
    if expected_mode == "incremental":
        assert session.target_watermark == NOW
        assert session.incremental_start == datetime(2026, 1, 1, tzinfo=timezone.utc)
        assert contexts[0].window_start == session.incremental_start
    else:
        assert session.reconciliation_upper_bound == NOW
        assert session.reconciliation_start == datetime(
            2025, 11, 17, tzinfo=timezone.utc
        )
        assert contexts[0].window_start == session.reconciliation_start


def test_resume_restores_cursor_and_original_session_plan_before_fetch(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    original_payload = serialize_active_sync_session(session)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source_sync_state SET cursor = 'saved-position' WHERE source_id = :id"),
            {"id": source_id},
        )
    observed = {}

    def inspect_state_before_fetch(cursor):
        with inventory_engine.connect() as connection:
            observed["payload"] = connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        observed["cursor"] = cursor
        return CollectorPage((), None, False)

    def inspect_context(cursor, context):
        assert isinstance(context, SyncContext)
        assert cursor == "saved-position"
        assert context.session_id == session.session_id
        assert context.phase == session.phase
        assert context.window_index == session.window_index
        assert context.window_start == session.window_start
        assert context.window_end == session.window_end
        assert context.historical_start == session.historical_start
        assert context.initial_session_started_at == session.created_at

    run_source_sync(
        inventory_engine,
        _collector(
            callback=inspect_state_before_fetch,
            context_callback=inspect_context,
        ),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.CONTINUE_SESSION,
            session_id=session.session_id,
        ),
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=1),
        ),
        clock=FakeClock(NOW),
    )

    assert observed == {"payload": original_payload, "cursor": "saved-position"}


def test_repeated_fetches_in_one_window_receive_equal_contexts(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    contexts = []

    def page_for_cursor(cursor):
        return (
            CollectorPage((), "second-page", True)
            if cursor is None
            else CollectorPage((), None, False)
        )

    run_source_sync(
        inventory_engine,
        _collector(
            callback=page_for_cursor,
            context_callback=lambda cursor, context: contexts.append(context),
        ),
        decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=2),
        ),
        clock=FakeClock(NOW),
    )

    assert len(contexts) == 2
    assert contexts[0] == contexts[1]


def _two_window_session():
    return ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id="two-window-session",
        mode="incremental",
        phase="incremental",
        window_index=4,
        window_start=NOW - timedelta(days=20),
        window_end=NOW - timedelta(days=10),
        created_at=NOW - timedelta(days=20),
        incremental_start=NOW - timedelta(days=20),
        target_watermark=NOW,
        incremental_overlap_days=0,
    )


def _final_incremental_session():
    return ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id="final-incremental-session",
        mode="incremental",
        phase="incremental",
        window_index=0,
        window_start=NOW - timedelta(days=2),
        window_end=NOW,
        created_at=NOW - timedelta(days=2),
        incremental_start=NOW - timedelta(days=2),
        target_watermark=NOW,
        incremental_overlap_days=7,
    )


def _final_reconciliation_session():
    return ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id="final-reconciliation-session",
        mode="reconciliation",
        phase="reconciliation",
        window_index=0,
        window_start=NOW - timedelta(days=30),
        window_end=NOW,
        created_at=NOW - timedelta(days=30),
        reconciliation_start=NOW - timedelta(days=30),
        reconciliation_upper_bound=NOW,
        reconciliation_overlap_days=3,
    )


def test_last_page_advances_window_atomically_and_next_fetch_uses_new_context(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    session_plan = replace(
        _two_window_session(),
        window_start=NOW - timedelta(days=30),
        window_end=NOW - timedelta(days=20),
        incremental_start=NOW - timedelta(days=30),
    )
    session = _save_session(inventory_engine, source_id, session_plan)
    contexts = []
    calls = []

    def page(cursor):
        calls.append(cursor)
        return CollectorPage(
            (RawSourceRecord("window-{}".format(len(calls)), {"v": 1}),),
            None,
            False,
        )

    def inspect_context(cursor, context):
        contexts.append(context)

    result = run_source_sync(
        inventory_engine,
        _collector(callback=page, context_callback=inspect_context),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
        ),
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=2),
        ),
        clock=FakeClock(NOW),
    )

    assert result.status == "succeeded"
    assert calls == [None, None]
    assert [context.window_index for context in contexts] == [4, 5]
    assert contexts[1].window_start == session.window_end
    expected_next_end = session.window_end + (session.window_end - session.window_start)
    assert contexts[1].window_end == expected_next_end
    with inventory_engine.connect() as connection:
        saved = deserialize_active_sync_session(
            connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        )
        assert connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == 2
        run = connection.execute(
            select(SourceRun.records_received).where(SourceRun.id == result.source_run_id)
        ).scalar_one()
    assert saved.window_index == 6
    assert saved.window_start == expected_next_end
    assert saved.window_end == session.target_watermark
    assert run == 2


def test_bounded_run_after_window_transition_resumes_at_new_window(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _two_window_session())
    policy = replace(
        SyncPolicy(), execution=replace(SyncPolicy().execution, max_pages_per_run=1)
    )
    first_contexts = []
    first = run_source_sync(
        inventory_engine,
        _collector(
            callback=lambda cursor: CollectorPage((), None, False),
            context_callback=lambda cursor, context: first_contexts.append(context),
        ),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
        ),
        policy=policy,
        clock=FakeClock(NOW),
    )
    assert first.status == "succeeded"
    assert first.more_pages is False and first.next_cursor is None
    assert first.session_pending is True
    with inventory_engine.connect() as connection:
        saved = deserialize_active_sync_session(
            connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        )
        assert connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one() is None
    assert saved.window_index == session.window_index + 1

    resumed_contexts = []
    resumed = run_source_sync(
        inventory_engine,
        _collector(
            callback=lambda cursor: CollectorPage((), None, False),
            context_callback=lambda cursor, context: resumed_contexts.append(
                (cursor, context)
            ),
        ),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
        ),
        policy=SyncPolicy(),
        clock=FakeClock(NOW),
    )
    assert resumed.status == "succeeded"
    assert resumed_contexts[0][0] is None
    assert resumed_contexts[0][1].window_index == session.window_index + 1


def test_deadline_immediately_after_window_transition_keeps_session_pending(
    inventory_engine, monkeypatch
):
    import security_agent.sync.engine as sync_engine

    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _two_window_session())
    clock = FakeClock(NOW)
    original_persist = sync_engine._persist_page

    def persist_then_reach_deadline(*args, **kwargs):
        result = original_persist(*args, **kwargs)
        clock.advance_monotonic(301)
        return result

    monkeypatch.setattr(sync_engine, "_persist_page", persist_then_reach_deadline)
    contexts = []
    result = run_source_sync(
        inventory_engine,
        _collector(
            callback=lambda cursor: CollectorPage((), None, False),
            context_callback=lambda cursor, context: contexts.append(context),
        ),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
        ),
        policy=SyncPolicy(),
        clock=clock,
    )

    assert len(contexts) == 1
    assert result.more_pages is False
    assert result.next_cursor is None
    assert result.session_pending is True
    with inventory_engine.connect() as connection:
        saved = deserialize_active_sync_session(
            connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        )
        cursor = connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one()
    assert saved.window_index == session.window_index + 1
    assert cursor is None


@pytest.mark.parametrize("mode", ["incremental", "reconciliation"])
def test_final_window_atomically_finalizes_incremental_and_reconciliation(
    inventory_engine, mode
):
    source_id = _enable_nvd(inventory_engine)
    final_session = (
        _final_incremental_session()
        if mode == "incremental"
        else _final_reconciliation_session()
    )
    _save_session(inventory_engine, source_id, final_session)
    previous_watermark = "2026-01-07T00:00:00.000000Z"
    previous_initial = "2026-01-08T00:00:00.000000Z"
    previous_incremental = (
        NOW.isoformat(timespec="microseconds").replace("+00:00", "Z")
        if mode == "reconciliation"
        else "2026-01-09T23:00:00.000000Z"
    )
    previous_reconciliation = "2026-01-09T23:00:00.000000Z"
    previous_reconciliation_upper = "2026-01-09T22:00:00.000000Z"
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET cursor = 'last-page', "
                "data_watermark = :watermark, "
                "last_initial_completed_at = :initial, "
                "last_incremental_completed_at = :incremental, "
                "last_reconciliation_completed_at = :reconciliation, "
                "last_reconciliation_upper_bound = :reconciliation_upper "
                "WHERE source_id = :id"
            ),
            {
                "id": source_id,
                "watermark": previous_watermark,
                "initial": previous_initial,
                "incremental": previous_incremental,
                "reconciliation": previous_reconciliation,
                "reconciliation_upper": previous_reconciliation_upper,
            },
        )
    calls = []
    result = run_source_sync(
        inventory_engine,
        _collector(
            calls,
            callback=lambda cursor: CollectorPage(
                (RawSourceRecord("final-window", {"v": 1}),), None, False
            ),
        ),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.CONTINUE_SESSION,
            session_id=final_session.session_id,
        ),
        policy=SyncPolicy(),
        clock=FakeClock(NOW),
    )
    assert result.status == "succeeded"
    assert result.more_pages is False
    assert result.next_cursor is None
    assert result.session_pending is False
    assert calls == ["last-page"]
    with inventory_engine.connect() as connection:
        state = connection.execute(
            select(
                SourceSyncState.status,
                SourceSyncState.data_watermark,
                SourceSyncState.last_initial_completed_at,
                SourceSyncState.last_incremental_completed_at,
                SourceSyncState.last_reconciliation_completed_at,
                SourceSyncState.last_reconciliation_upper_bound,
                SourceSyncState.last_success_at,
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
                SourceSyncState.consecutive_failures,
                SourceSyncState.last_error_code,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
        run = connection.execute(
            select(SourceRun.status, SourceRun.finished_at, SourceRun.records_received)
            .where(SourceRun.id == result.source_run_id)
        ).one()

    completed_at = NOW.isoformat(timespec="microseconds").replace("+00:00", "Z")
    assert state.status == "succeeded"
    assert state.last_initial_completed_at == previous_initial
    assert state.last_success_at == completed_at
    assert state.active_sync_session is None and state.cursor is None
    assert state.active_run_id is None and state.lease_expires_at is None
    assert state.consecutive_failures == 0 and state.last_error_code is None
    assert run.status == "succeeded" and run.finished_at == completed_at
    assert run.records_received == 1

    if mode == "incremental":
        assert state.data_watermark == completed_at
        assert state.last_incremental_completed_at == completed_at
        assert state.last_reconciliation_completed_at == previous_reconciliation
        assert state.last_reconciliation_upper_bound == previous_reconciliation_upper
    else:
        assert state.data_watermark == previous_watermark
        assert state.last_incremental_completed_at == previous_incremental
        assert state.last_reconciliation_completed_at == completed_at
        assert state.last_reconciliation_upper_bound == completed_at

    repository = SqliteSchedulerRepository(inventory_engine)
    scheduler = SyncScheduler(SyncPolicy(), FakeClock(NOW))
    nvd_state = next(
        item for item in repository.list_states() if item.source_code == "nvd"
    )
    next_decision = scheduler.schedule([nvd_state])[0]
    assert next_decision.action is ScheduleAction.NOT_DUE


def test_intermediate_reconciliation_window_remains_pending(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    final_session = _final_reconciliation_session()
    intermediate_session = replace(
        final_session,
        window_end=final_session.window_start + timedelta(days=10),
    )
    _save_session(inventory_engine, source_id, intermediate_session)
    result = run_source_sync(
        inventory_engine,
        _collector(callback=lambda cursor: CollectorPage((), None, False)),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.CONTINUE_SESSION,
            session_id=intermediate_session.session_id,
        ),
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=1),
        ),
        clock=FakeClock(NOW),
    )

    assert result.status == "succeeded"
    assert result.more_pages is False and result.session_pending is True
    with inventory_engine.connect() as connection:
        saved_session, cursor, completed_at, upper_bound = connection.execute(
            select(
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.last_reconciliation_completed_at,
                SourceSyncState.last_reconciliation_upper_bound,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
    saved = deserialize_active_sync_session(saved_session)
    assert saved.window_index == intermediate_session.window_index + 1
    assert saved.window_start == intermediate_session.window_end
    assert cursor is None
    assert completed_at is None and upper_bound is None


@pytest.mark.parametrize(
    ("mode", "completion_column"),
    [
        ("incremental", "last_incremental_completed_at"),
        ("reconciliation", "last_reconciliation_upper_bound"),
    ],
)
def test_incremental_and_reconciliation_terminal_rollback_is_resumable(
    inventory_engine, mode, completion_column
):
    source_id = _enable_nvd(inventory_engine)
    session = (
        _final_incremental_session()
        if mode == "incremental"
        else _final_reconciliation_session()
    )
    _save_session(inventory_engine, source_id, session)
    terminal_time = NOW.isoformat(timespec="microseconds").replace("+00:00", "Z")
    cursor = "terminal-{}-cursor".format(mode)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET cursor = :cursor, "
                "data_watermark = '2026-01-01T00:00:00.000000Z' "
                "WHERE source_id = :id"
            ),
            {"cursor": cursor, "id": source_id},
        )
        connection.exec_driver_sql(
            "CREATE TRIGGER fail_" + mode + "_terminal_update "
            "BEFORE UPDATE OF " + completion_column + " ON source_sync_state "
            "WHEN NEW." + completion_column + " = '" + terminal_time + "' "
            "BEGIN SELECT RAISE(ABORT, 'injected terminal update failure'); END"
        )

    with pytest.raises(SyncExecutionError):
        run_source_sync(
            inventory_engine,
            _collector(
                callback=lambda requested_cursor: CollectorPage(
                    (RawSourceRecord("rollback-{}".format(mode), {"v": 1}),),
                    None,
                    False,
                )
            ),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.CONTINUE_SESSION,
                session_id=session.session_id,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )

    with inventory_engine.connect() as connection:
        saved_json, saved_cursor, watermark, active_run_id, lease_expires_at = (
            connection.execute(
                select(
                    SourceSyncState.active_sync_session,
                    SourceSyncState.cursor,
                    SourceSyncState.data_watermark,
                    SourceSyncState.active_run_id,
                    SourceSyncState.lease_expires_at,
                )
                .where(SourceSyncState.source_id == source_id)
            ).one()
        )
        latest_run = connection.execute(
            select(SourceRun.status, SourceRun.records_received)
            .order_by(SourceRun.id.desc())
            .limit(1)
        ).one()
        record_count = connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one()
    assert saved_json is not None
    assert deserialize_active_sync_session(saved_json) == session
    assert saved_cursor == cursor
    assert watermark == "2026-01-01T00:00:00.000000Z"
    assert active_run_id is not None and lease_expires_at is not None
    assert latest_run == ("running", 0)
    assert record_count == 0

    with inventory_engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER fail_" + mode + "_terminal_update")
        connection.execute(
            text(
                "UPDATE source_sync_state SET lease_expires_at = "
                "'2000-01-01T00:00:00.000000Z' WHERE source_id = :id"
            ),
            {"id": source_id},
        )

    resumed = run_source_sync(
        inventory_engine,
        _collector(callback=lambda requested_cursor: CollectorPage((), None, False)),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.CONTINUE_SESSION,
            session_id=session.session_id,
        ),
        policy=SyncPolicy(),
        clock=FakeClock(NOW),
    )
    assert resumed.status == "succeeded"
    assert resumed.more_pages is False and resumed.session_pending is False
    with inventory_engine.connect() as connection:
        state = connection.execute(
            select(
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
    assert state == (None, None, None, None)


@pytest.mark.parametrize("mode", ["incremental", "reconciliation"])
def test_invalid_record_on_terminal_lifecycle_page_rolls_back_without_failure_finalization(
    inventory_engine, mode
):
    source_id = _enable_nvd(inventory_engine)
    session = (
        _final_incremental_session()
        if mode == "incremental"
        else _final_reconciliation_session()
    )
    _save_session(inventory_engine, source_id, session)
    original_cursor = "terminal-{}-cursor".format(mode)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET cursor = :cursor, "
                "data_watermark = '2026-01-01T00:00:00.000000Z' "
                "WHERE source_id = :source_id"
            ),
            {"cursor": original_cursor, "source_id": source_id},
        )

    with pytest.raises(SyncExecutionError) as error_info:
        run_source_sync(
            inventory_engine,
            _collector(
                callback=lambda cursor: CollectorPage(
                    (RawSourceRecord("CVE-2026-1234", {"value": "\ud800"}),),
                    None,
                    False,
                )
            ),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.CONTINUE_SESSION,
                session_id=session.session_id,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
            sleeper=FakeSleeper(),
        )

    error = error_info.value
    assert error.error_code == "SOURCE_RECORD_INVALID"
    assert error.diagnostic_context is not None
    assert error.diagnostic_context.external_record_id == "CVE-2026-1234"
    assert error.diagnostic_context.category == "payload_utf8_encoding_failed"
    assert error.diagnostic_context.phase == mode

    with inventory_engine.connect() as connection:
        state = connection.execute(
            select(
                SourceSyncState.status,
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
        run = connection.execute(
            select(
                SourceRun.status,
                SourceRun.records_received,
                SourceRun.records_processed,
                SourceRun.diagnostic_context,
            ).where(SourceRun.id == error.source_run_id)
        ).one()
        records = connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :source_id"),
            {"source_id": source_id},
        ).all()
        revisions = connection.execute(
            text(
                "SELECT id FROM source_record_revision WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        ).all()

    assert state.status == "running"
    assert deserialize_active_sync_session(state.active_sync_session) == session
    assert state.cursor == original_cursor
    assert state.active_run_id == error.source_run_id
    assert state.lease_expires_at is not None
    assert run == ("running", 0, 0, None)
    assert records == []
    assert revisions == []


def test_scheduled_page_state_change_after_fetch_rolls_back_page(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _two_window_session())

    def replace_session_after_fetch(cursor):
        with inventory_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_sync_state SET cursor = 'changed' "
                    "WHERE source_id = :id"
                ),
                {"id": source_id},
            )
        return CollectorPage((RawSourceRecord("must-rollback", {"v": 1}),), None, False)

    with pytest.raises(SyncExecutionError):
        run_source_sync(
            inventory_engine,
            _collector(callback=replace_session_after_fetch),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.CONTINUE_SESSION,
                session_id=session.session_id,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == 0
        assert connection.execute(
            select(SourceRun.records_received).order_by(SourceRun.id.desc())
        ).scalar_one() == 0


def test_reused_cursor_is_allowed_after_window_transition(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _two_window_session())
    calls = []

    def page(cursor):
        calls.append(cursor)
        if len(calls) == 1 or len(calls) == 3:
            return CollectorPage((), "reused", True)
        return CollectorPage((), None, False)

    policy = replace(
        SyncPolicy(), execution=replace(SyncPolicy().execution, max_pages_per_run=3)
    )
    result = run_source_sync(
        inventory_engine,
        _collector(callback=page),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
        ),
        policy=policy,
        clock=FakeClock(NOW),
    )
    assert result.status == "succeeded"
    assert calls == [None, "reused", None]
    with inventory_engine.connect() as connection:
        saved = deserialize_active_sync_session(
            connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        )
        cursor = connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one()
    assert saved.window_index == session.window_index + 1
    assert cursor == "reused"


def test_window_transition_failure_rolls_back_last_page_and_counters(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _two_window_session())
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TRIGGER fail_window_transition "
                "BEFORE UPDATE OF active_sync_session ON source_sync_state "
                "BEGIN SELECT RAISE(ABORT, 'injected session update failure'); END"
            )
        )
    with pytest.raises(SyncExecutionError):
        run_source_sync(
            inventory_engine,
            _collector(
                callback=lambda cursor: CollectorPage(
                    (RawSourceRecord("rollback-window", {"v": 1}),), None, False
                )
            ),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.CONTINUE_SESSION,
                session_id=session.session_id,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )
    with inventory_engine.connect() as connection:
        saved_json, cursor = connection.execute(
            select(SourceSyncState.active_sync_session, SourceSyncState.cursor).where(
                SourceSyncState.source_id == source_id
            )
        ).one()
        assert connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == 0
        counters = connection.execute(
            select(SourceRun.records_received, SourceRun.records_processed).order_by(
                SourceRun.id.desc()
            )
        ).one()
    assert deserialize_active_sync_session(saved_json) == session
    assert cursor is None
    assert counters == (0, 0)


def test_expired_lease_takeover_resumes_after_committed_window_transition(
    inventory_engine,
):
    from security_agent.sync.engine import _persist_page
    from security_agent.sync.lease import _start_source_run

    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _two_window_session())
    policy = SyncPolicy()
    decision = ScheduleDecision(
        source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
    )
    owner = _start_source_run(
        inventory_engine,
        "nvd",
        max_pages=policy.execution.max_pages_per_run,
        decision=decision,
        policy=policy,
        clock=FakeClock(NOW),
    )
    transition = _persist_page(
        inventory_engine,
        source_id=source_id,
        source_run_id=owner.source_run_id,
        source_code="nvd",
        page=CollectorPage((), None, False),
        expected_session=session,
    )
    assert transition.window_advanced is True
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET lease_expires_at = "
                "'2000-01-01T00:00:00.000000Z' WHERE source_id = :id"
            ),
            {"id": source_id},
        )

    takeover = _start_source_run(
        inventory_engine,
        "nvd",
        max_pages=policy.execution.max_pages_per_run,
        decision=decision,
        policy=policy,
        clock=FakeClock(NOW),
    )
    assert takeover.source_run_id != owner.source_run_id
    assert takeover.cursor is None
    assert takeover.session == transition.session
    assert takeover.session.window_index == session.window_index + 1


def test_history_window_transition_keeps_phase_and_uses_saved_window_width(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    session = replace(
        _final_history_session(created_at=NOW - timedelta(days=30)),
        window_index=7,
        window_start=NOW - timedelta(days=20),
        window_end=NOW - timedelta(days=10),
    )
    _save_session(inventory_engine, source_id, session)
    policy = replace(
        SyncPolicy(), window=replace(SyncPolicy().window, max_window_days=3),
        execution=replace(SyncPolicy().execution, max_pages_per_run=1),
    )

    result = run_source_sync(
        inventory_engine,
        _collector(callback=lambda cursor: CollectorPage((), None, False)),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
        ),
        policy=policy,
        clock=FakeClock(NOW),
    )

    with inventory_engine.connect() as connection:
        saved = deserialize_active_sync_session(
            connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        )
    assert result.session_pending is True
    assert result.more_pages is False
    assert saved.phase == "initial_history"
    assert saved.window_index == 8
    assert saved.window_start == session.window_end
    assert saved.window_end == session.window_end + timedelta(days=10)


def test_last_history_page_atomically_hands_off_to_catchup_context(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _final_history_session())
    policy = replace(
        SyncPolicy(),
        window=replace(SyncPolicy().window, max_window_days=4),
        execution=replace(SyncPolicy().execution, max_pages_per_run=2),
    )
    contexts = []
    calls = []

    def page(cursor):
        calls.append(cursor)
        if len(calls) == 1:
            return CollectorPage((RawSourceRecord("history-final", {"v": 1}),), None, False)
        else:
            return CollectorPage(
                (RawSourceRecord("catchup-page", {"v": 1}),), "catchup-cursor", True
            )

    result = run_source_sync(
        inventory_engine,
        _collector(
            callback=page,
            context_callback=lambda cursor, context: contexts.append(context),
        ),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
        ),
        policy=policy,
        clock=FakeClock(NOW),
    )

    assert [context.phase for context in contexts] == [
        "initial_history",
        "initial_catchup",
    ]
    assert contexts[1].window_index == 0
    assert contexts[1].window_start == session.created_at
    assert contexts[1].window_end == session.created_at + timedelta(days=4)
    assert result.more_pages is True
    assert result.session_pending is True
    with inventory_engine.connect() as connection:
        payload, cursor = connection.execute(
            select(
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
            )
            .where(SourceSyncState.source_id == source_id)
        ).one()
        counters = connection.execute(
            select(SourceRun.records_received).order_by(SourceRun.id.desc())
        ).scalar_one()
    catchup_session = deserialize_active_sync_session(payload)
    assert catchup_session.session_id == session.session_id
    assert catchup_session.created_at == session.created_at
    assert catchup_session.phase == "initial_catchup"
    assert catchup_session.window_index == 0
    assert catchup_session.catchup_start == session.created_at
    assert catchup_session.catchup_upper_bound == NOW
    assert cursor == "catchup-cursor"
    assert counters == 2


def test_bounded_handoff_resumes_catchup_without_recalculating_saved_window(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _final_history_session())
    four_day_policy = replace(
        SyncPolicy(),
        window=replace(SyncPolicy().window, max_window_days=4),
        execution=replace(SyncPolicy().execution, max_pages_per_run=1),
    )
    first = run_source_sync(
        inventory_engine,
        _collector(callback=lambda cursor: CollectorPage((), None, False)),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
        ),
        policy=four_day_policy,
        clock=FakeClock(NOW),
    )
    assert first.more_pages is False
    assert first.session_pending is True
    with inventory_engine.connect() as connection:
        saved = deserialize_active_sync_session(
            connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        )
        assert connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one() is None
    assert saved.phase == "initial_catchup"
    assert saved.window_start == session.created_at
    assert saved.window_end == session.created_at + timedelta(days=4)

    one_day_policy = replace(
        SyncPolicy(),
        window=replace(SyncPolicy().window, max_window_days=1),
        execution=replace(SyncPolicy().execution, max_pages_per_run=1),
    )
    resumed_contexts = []
    resumed = run_source_sync(
        inventory_engine,
        _collector(
            callback=lambda cursor: CollectorPage((), None, False),
            context_callback=lambda cursor, context: resumed_contexts.append(
                (cursor, context)
            ),
        ),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
        ),
        policy=one_day_policy,
        clock=FakeClock(NOW),
    )
    assert resumed_contexts[0][0] is None
    assert resumed_contexts[0][1].phase == "initial_catchup"
    assert resumed_contexts[0][1].window_start == saved.window_start
    assert resumed_contexts[0][1].window_end == saved.window_end
    assert resumed.more_pages is False
    assert resumed.session_pending is True
    with inventory_engine.connect() as connection:
        resumed_session = deserialize_active_sync_session(
            connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        )
        cursor = connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one()
    assert resumed_session.phase == "initial_catchup"
    assert resumed_session.window_index == 1
    assert resumed_session.window_start == session.created_at + timedelta(days=4)
    assert resumed_session.window_end == session.created_at + timedelta(days=8)
    assert cursor is None


def test_deadline_after_initial_handoff_preserves_catchup_plan(
    inventory_engine, monkeypatch
):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _final_history_session())
    clock = FakeClock(NOW)
    original_persist = engine_module._persist_page

    def persist_then_reach_deadline(*args, **kwargs):
        result = original_persist(*args, **kwargs)
        if result.phase_advanced:
            clock.advance_monotonic(301)
        return result

    monkeypatch.setattr(engine_module, "_persist_page", persist_then_reach_deadline)
    result = run_source_sync(
        inventory_engine,
        _collector(callback=lambda cursor: CollectorPage((), None, False)),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
        ),
        policy=SyncPolicy(),
        clock=clock,
    )

    assert result.more_pages is False
    assert result.session_pending is True
    with inventory_engine.connect() as connection:
        saved = deserialize_active_sync_session(
            connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        )
        cursor = connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one()
    assert saved.phase == "initial_catchup"
    assert saved.window_index == 0
    assert cursor is None


def _final_catchup_session():
    history = _final_history_session()
    return replace(
        history,
        phase="initial_catchup",
        window_index=0,
        window_start=history.created_at,
        window_end=NOW,
        catchup_start=history.created_at,
        catchup_upper_bound=NOW,
    )


def test_last_catchup_window_atomically_finalizes_initial_session(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    catchup = _final_catchup_session()
    _save_session(inventory_engine, source_id, catchup)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET cursor = 'catchup-last-page', "
                "last_incremental_completed_at = '2025-01-01T00:00:00Z', "
                "last_reconciliation_completed_at = '2025-02-01T00:00:00Z' "
                "WHERE source_id = :id"
            ),
            {"id": source_id},
        )

    result = run_source_sync(
        inventory_engine,
        _collector(
            callback=lambda cursor: CollectorPage(
                (RawSourceRecord("terminal-record", {"v": 1}),), None, False
            )
        ),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=catchup.session_id
        ),
        policy=SyncPolicy(),
        clock=FakeClock(NOW),
    )

    assert result.more_pages is False
    assert result.session_pending is False
    with inventory_engine.connect() as connection:
        state = connection.execute(
            select(
                SourceSyncState.status,
                SourceSyncState.data_watermark,
                SourceSyncState.last_initial_completed_at,
                SourceSyncState.last_success_at,
                SourceSyncState.last_incremental_completed_at,
                SourceSyncState.last_reconciliation_completed_at,
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
        run = connection.execute(
            select(
                SourceRun.status,
                SourceRun.finished_at,
                SourceRun.records_received,
                SourceRun.records_processed,
                SourceRun.records_created,
            ).where(SourceRun.id == result.source_run_id)
        ).one()
        record_count = connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one()
    assert state.status == "succeeded"
    assert state.data_watermark == "2026-01-10T00:00:00.000000Z"
    assert state.last_initial_completed_at == state.last_success_at
    assert state.last_initial_completed_at == run.finished_at
    assert state.last_incremental_completed_at == "2025-01-01T00:00:00Z"
    assert state.last_reconciliation_completed_at == "2025-02-01T00:00:00Z"
    assert state.active_sync_session is None and state.cursor is None
    assert state.active_run_id is None and state.lease_expires_at is None
    assert run.status == "succeeded"
    assert (run.records_received, run.records_processed, run.records_created) == (1, 1, 1)
    assert record_count == 1


@pytest.mark.parametrize(
    "column,condition",
    [
        ("data_watermark", "NEW.status = 'succeeded'"),
        ("last_initial_completed_at", "NEW.status = 'succeeded'"),
        ("last_success_at", "NEW.status = 'succeeded'"),
        ("active_sync_session", "NEW.status = 'succeeded'"),
        ("cursor", "NEW.status = 'succeeded'"),
        ("active_run_id", "NEW.status = 'succeeded'"),
        ("lease_expires_at", "NEW.status = 'succeeded'"),
    ],
)
def test_terminal_finalization_update_failure_rolls_back_page_and_resumes(
    inventory_engine, column, condition
):
    source_id = _enable_nvd(inventory_engine)
    catchup = _final_catchup_session()
    _save_session(inventory_engine, source_id, catchup)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET cursor = 'terminal-cursor' "
                "WHERE source_id = :id"
            ),
            {"id": source_id},
        )
        connection.exec_driver_sql(
            "CREATE TRIGGER fail_terminal_" + column + " "
            "BEFORE UPDATE OF " + column + " ON source_sync_state "
            "WHEN " + condition + " "
            "BEGIN SELECT RAISE(ABORT, 'injected terminal update failure'); END"
        )

    with pytest.raises(SyncExecutionError):
        run_source_sync(
            inventory_engine,
            _collector(
                callback=lambda cursor: CollectorPage(
                    (RawSourceRecord("rollback-terminal", {"v": 1}),), None, False
                )
            ),
            decision=ScheduleDecision(
                source_id, ScheduleAction.CONTINUE_SESSION, session_id=catchup.session_id
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )

    with inventory_engine.connect() as connection:
        saved_json, cursor, watermark, completed = connection.execute(
            select(
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.data_watermark,
                SourceSyncState.last_initial_completed_at,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
        run = connection.execute(
            select(SourceRun.status, SourceRun.records_received).order_by(
                SourceRun.id.desc()
            )
        ).one()
        record_count = connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one()
    assert deserialize_active_sync_session(saved_json) == catchup
    assert cursor == "terminal-cursor"
    assert watermark is None and completed is None
    assert run == ("failed", 0)
    assert record_count == 0

    with inventory_engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER fail_terminal_" + column)
    resumed = run_source_sync(
        inventory_engine,
        _collector(callback=lambda cursor: CollectorPage((), None, False)),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=catchup.session_id
        ),
        policy=SyncPolicy(),
        clock=FakeClock(NOW),
    )
    assert resumed.session_pending is False
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceSyncState.active_sync_session).where(
                SourceSyncState.source_id == source_id
            )
        ).scalar_one() is None


def test_terminal_retry_deletes_matching_page_error_atomically(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    catchup = _final_catchup_session()
    _save_session(inventory_engine, source_id, catchup)
    page_key = make_page_error_key(
        catchup.session_id, catchup.phase, catchup.window_index, None
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, created_at, updated_at) "
                "VALUES (:source_id, :key, :session, :phase, 0, 1, :retry, :now, :now)"
            ),
            {
                "source_id": source_id,
                "key": page_key,
                "session": catchup.session_id,
                "phase": catchup.phase,
                "retry": "2026-01-10T00:00:00.000000Z",
                "now": "2026-01-10T00:00:00.000000Z",
            },
        )
    result = run_source_sync(
        inventory_engine,
        _collector(callback=lambda cursor: CollectorPage((), None, False)),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.RETRY_PAGE,
            session_id=catchup.session_id,
            page_error_key=page_key,
        ),
        policy=SyncPolicy(),
        clock=FakeClock(NOW),
    )
    assert result.session_pending is False
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT COUNT(*) FROM sync_page_errors WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == 0


def test_terminal_retry_delete_failure_rolls_back_entire_finalization(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    catchup = _final_catchup_session()
    _save_session(inventory_engine, source_id, catchup)
    page_key = make_page_error_key(
        catchup.session_id, catchup.phase, catchup.window_index, None
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, created_at, updated_at) "
                "VALUES (:source_id, :key, :session, :phase, 0, 1, :retry, :now, :now)"
            ),
            {
                "source_id": source_id,
                "key": page_key,
                "session": catchup.session_id,
                "phase": catchup.phase,
                "retry": "2026-01-10T00:00:00.000000Z",
                "now": "2026-01-10T00:00:00.000000Z",
            },
        )
        connection.exec_driver_sql(
            "CREATE TRIGGER fail_terminal_retry_delete "
            "BEFORE DELETE ON sync_page_errors "
            "BEGIN SELECT RAISE(ABORT, 'injected page error delete failure'); END"
        )

    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(
            inventory_engine,
            _collector(
                callback=lambda cursor: CollectorPage(
                    (RawSourceRecord("retry-rollback", {"v": 1}),), None, False
                )
            ),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.RETRY_PAGE,
                session_id=catchup.session_id,
                page_error_key=page_key,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )
    assert error.value.error_code == "DATABASE_ERROR"

    with inventory_engine.connect() as connection:
        saved_json, cursor, watermark, completed = connection.execute(
            select(
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.data_watermark,
                SourceSyncState.last_initial_completed_at,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
        page_errors = connection.execute(
            text("SELECT page_error_key FROM sync_page_errors WHERE source_id = :id"),
            {"id": source_id},
        ).scalars().all()
        run = connection.execute(
            select(SourceRun.status, SourceRun.records_received).order_by(
                SourceRun.id.desc()
            )
        ).one()
        records = connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).all()
    assert deserialize_active_sync_session(saved_json) == catchup
    assert cursor is None and watermark is None and completed is None
    assert page_errors == [page_key]
    assert run == ("failed", 0)
    assert records == []

    with inventory_engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER fail_terminal_retry_delete")
    resumed = run_source_sync(
        inventory_engine,
        _collector(callback=lambda cursor: CollectorPage((), None, False)),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.RETRY_PAGE,
            session_id=catchup.session_id,
            page_error_key=page_key,
        ),
        policy=SyncPolicy(),
        clock=FakeClock(NOW),
    )
    assert resumed.session_pending is False
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT COUNT(*) FROM sync_page_errors WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == 0


def test_terminal_page_persistence_receives_engine_clock_instance(
    inventory_engine, monkeypatch
):
    source_id = _enable_nvd(inventory_engine)
    catchup = _final_catchup_session()
    _save_session(inventory_engine, source_id, catchup)
    clock = FakeClock(NOW)
    original_persist = engine_module._persist_page
    seen_clocks = []

    def capture_clock(*args, **kwargs):
        seen_clocks.append(kwargs.get("clock"))
        return original_persist(*args, **kwargs)

    monkeypatch.setattr(engine_module, "_persist_page", capture_clock)
    result = run_source_sync(
        inventory_engine,
        _collector(callback=lambda cursor: CollectorPage((), None, False)),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=catchup.session_id
        ),
        policy=SyncPolicy(),
        clock=clock,
    )
    assert result.session_pending is False
    assert seen_clocks == [clock]


def test_terminal_source_run_completion_failure_rolls_back_page_and_checkpoint(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    catchup = _final_catchup_session()
    _save_session(inventory_engine, source_id, catchup)
    with inventory_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER fail_terminal_run_success "
            "BEFORE UPDATE OF status ON source_run "
            "WHEN NEW.status = 'succeeded' "
            "BEGIN SELECT RAISE(ABORT, 'injected run completion failure'); END"
        )

    with pytest.raises(SyncExecutionError):
        run_source_sync(
            inventory_engine,
            _collector(
                callback=lambda cursor: CollectorPage(
                    (RawSourceRecord("rollback-run", {"v": 1}),), None, False
                )
            ),
            decision=ScheduleDecision(
                source_id, ScheduleAction.CONTINUE_SESSION, session_id=catchup.session_id
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )

    with inventory_engine.connect() as connection:
        saved_json, watermark, completed = connection.execute(
            select(
                SourceSyncState.active_sync_session,
                SourceSyncState.data_watermark,
                SourceSyncState.last_initial_completed_at,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
        run = connection.execute(
            select(SourceRun.status, SourceRun.records_received).order_by(
                SourceRun.id.desc()
            )
        ).one()
        record_count = connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one()
    assert deserialize_active_sync_session(saved_json) == catchup
    assert watermark is None and completed is None
    assert run == ("failed", 0)
    assert record_count == 0


def test_takeover_before_terminal_persistence_rejects_stale_owner(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    catchup = _final_catchup_session()
    _save_session(inventory_engine, source_id, catchup)

    def take_over(cursor):
        with inventory_engine.begin() as connection:
            replacement_run_id = connection.execute(
                SourceRun.__table__.insert().values(
                    source_id=source_id,
                    started_at="2026-01-10T00:00:00.000000Z",
                    status="running",
                    records_received=0,
                    records_processed=0,
                    records_created=0,
                    records_updated=0,
                )
            ).inserted_primary_key[0]
            connection.execute(
                text(
                    "UPDATE source_sync_state SET active_run_id = :run_id, "
                    "lease_expires_at = '2999-01-01T00:00:00.000000Z' "
                    "WHERE source_id = :source_id"
                ),
                {"run_id": replacement_run_id, "source_id": source_id},
            )
        return CollectorPage((RawSourceRecord("stale-page", {"v": 1}),), None, False)

    with pytest.raises(SyncLeaseLostError):
        run_source_sync(
            inventory_engine,
            _collector(callback=take_over),
            decision=ScheduleDecision(
                source_id, ScheduleAction.CONTINUE_SESSION, session_id=catchup.session_id
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )
    with inventory_engine.connect() as connection:
        saved_json, watermark = connection.execute(
            select(
                SourceSyncState.active_sync_session,
                SourceSyncState.data_watermark,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
        assert deserialize_active_sync_session(saved_json) == catchup
        assert watermark is None
        assert connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == 0


def test_catchup_bounded_before_terminal_page_stays_pending(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    catchup = _final_catchup_session()
    _save_session(inventory_engine, source_id, catchup)
    result = run_source_sync(
        inventory_engine,
        _collector(callback=lambda cursor: CollectorPage((), "next", True)),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=catchup.session_id
        ),
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=1),
        ),
        clock=FakeClock(NOW),
    )
    assert result.more_pages is True and result.session_pending is True
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceSyncState.active_sync_session).where(
                SourceSyncState.source_id == source_id
            )
        ).scalar_one() is not None


def test_intermediate_catchup_window_advances_without_finalizing(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    terminal = _final_catchup_session()
    intermediate = replace(
        terminal,
        window_end=terminal.window_start + timedelta(days=3),
    )
    _save_session(inventory_engine, source_id, intermediate)
    result = run_source_sync(
        inventory_engine,
        _collector(
            callback=lambda cursor: CollectorPage(
                (RawSourceRecord("intermediate-catchup", {"v": 1}),), None, False
            )
        ),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.CONTINUE_SESSION,
            session_id=intermediate.session_id,
        ),
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=1),
        ),
        clock=FakeClock(NOW),
    )
    assert result.more_pages is False and result.session_pending is True
    with inventory_engine.connect() as connection:
        saved_json, cursor, watermark, status = connection.execute(
            select(
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.data_watermark,
                SourceSyncState.status,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
    saved = deserialize_active_sync_session(saved_json)
    assert saved.phase == "initial_catchup"
    assert saved.window_index == intermediate.window_index + 1
    assert saved.window_start == intermediate.window_end
    assert saved.window_end == intermediate.window_end + (
        intermediate.window_end - intermediate.window_start
    )
    assert cursor is None and watermark is None and status == "succeeded"


def test_catchup_deadline_before_terminal_page_stays_pending(
    inventory_engine, monkeypatch
):
    source_id = _enable_nvd(inventory_engine)
    catchup = _final_catchup_session()
    _save_session(inventory_engine, source_id, catchup)
    clock = FakeClock(NOW)
    original_persist = engine_module._persist_page

    def persist_then_deadline(*args, **kwargs):
        result = original_persist(*args, **kwargs)
        clock.advance_monotonic(301)
        return result

    monkeypatch.setattr(engine_module, "_persist_page", persist_then_deadline)
    result = run_source_sync(
        inventory_engine,
        _collector(callback=lambda cursor: CollectorPage((), "next", True)),
        decision=ScheduleDecision(
            source_id, ScheduleAction.CONTINUE_SESSION, session_id=catchup.session_id
        ),
        policy=SyncPolicy(),
        clock=clock,
    )
    assert result.more_pages is True and result.session_pending is True
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceSyncState.active_sync_session).where(
                SourceSyncState.source_id == source_id
            )
        ).scalar_one() is not None


@pytest.mark.parametrize("handoff_time", [NOW, NOW - timedelta(seconds=1)])
def test_invalid_catchup_time_rolls_back_history_page_and_counters(
    inventory_engine, handoff_time
):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(
        inventory_engine, source_id, _final_history_session(created_at=NOW)
    )

    class SequencedClock:
        def __init__(self):
            self.values = [NOW, handoff_time]

        def now(self):
            return self.values.pop(0)

        def monotonic(self):
            return 0.0

    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(
            inventory_engine,
            _collector(
                callback=lambda cursor: CollectorPage(
                    (RawSourceRecord("must-rollback-time", {"v": 1}),), None, False
                )
            ),
            decision=ScheduleDecision(
                source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
            ),
            policy=SyncPolicy(),
            clock=SequencedClock(),
        )
    assert error.value.error_code == "SYNC_INTERNAL_ERROR"
    with inventory_engine.connect() as connection:
        saved_json, cursor = connection.execute(
            select(SourceSyncState.active_sync_session, SourceSyncState.cursor).where(
                SourceSyncState.source_id == source_id
            )
        ).one()
        assert connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == 0
        counters = connection.execute(
            select(SourceRun.records_received, SourceRun.records_processed).order_by(
                SourceRun.id.desc()
            )
        ).one()
    assert deserialize_active_sync_session(saved_json) == session
    assert cursor is None
    assert counters == (0, 0)


def test_naive_catchup_clock_rolls_back_history_page(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _final_history_session())

    class SequencedClock:
        def __init__(self):
            self.calls = 0

        def now(self):
            self.calls += 1
            return NOW if self.calls == 1 else NOW.replace(tzinfo=None)

        def monotonic(self):
            return 0.0

    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(
            inventory_engine,
            _collector(
                callback=lambda cursor: CollectorPage(
                    (RawSourceRecord("must-rollback-zone", {"v": 1}),), None, False
                )
            ),
            decision=ScheduleDecision(
                source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
            ),
            policy=SyncPolicy(),
            clock=SequencedClock(),
        )
    assert error.value.error_code == "SYNC_INTERNAL_ERROR"
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == 0
        assert connection.execute(
            select(SourceRun.records_received).order_by(SourceRun.id.desc())
        ).scalar_one() == 0


def test_catchup_session_update_failure_rolls_back_history_page_and_counters(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _final_history_session())
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TRIGGER fail_catchup_session_update "
                "BEFORE UPDATE OF active_sync_session ON source_sync_state "
                "BEGIN SELECT RAISE(ABORT, 'injected catchup update failure'); END"
            )
        )
    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(
            inventory_engine,
            _collector(
                callback=lambda cursor: CollectorPage(
                    (RawSourceRecord("must-rollback-session", {"v": 1}),), None, False
                )
            ),
            decision=ScheduleDecision(
                source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )
    assert error.value.error_code == "DATABASE_ERROR"
    with inventory_engine.connect() as connection:
        saved_json, cursor = connection.execute(
            select(SourceSyncState.active_sync_session, SourceSyncState.cursor).where(
                SourceSyncState.source_id == source_id
            )
        ).one()
        assert connection.execute(
            text("SELECT COUNT(*) FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == 0
        counters = connection.execute(
            select(SourceRun.records_received, SourceRun.records_processed).order_by(
                SourceRun.id.desc()
            )
        ).one()
    assert deserialize_active_sync_session(saved_json) == session
    assert cursor is None
    assert counters == (0, 0)


def test_takeover_after_history_handoff_restores_catchup_plan(inventory_engine):
    from security_agent.sync.engine import _persist_page
    from security_agent.sync.lease import _start_source_run

    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _final_history_session())
    policy = SyncPolicy()
    decision = ScheduleDecision(
        source_id, ScheduleAction.CONTINUE_SESSION, session_id=session.session_id
    )
    owner = _start_source_run(
        inventory_engine,
        "nvd",
        max_pages=policy.execution.max_pages_per_run,
        decision=decision,
        policy=policy,
        clock=FakeClock(NOW),
    )
    transition = _persist_page(
        inventory_engine,
        source_id=source_id,
        source_run_id=owner.source_run_id,
        source_code="nvd",
        page=CollectorPage((), None, False),
        expected_session=session,
        policy=policy,
        clock=FakeClock(NOW),
    )
    assert transition.phase_advanced is True
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET lease_expires_at = "
                "'2000-01-01T00:00:00.000000Z' WHERE source_id = :id"
            ),
            {"id": source_id},
        )

    takeover = _start_source_run(
        inventory_engine,
        "nvd",
        max_pages=policy.execution.max_pages_per_run,
        decision=decision,
        policy=policy,
        clock=FakeClock(NOW),
    )
    assert takeover.source_run_id != owner.source_run_id
    assert takeover.cursor is None
    assert takeover.session == transition.session
    assert takeover.session.phase == "initial_catchup"
    assert takeover.session.window_index == 0


def test_retry_page_on_final_history_page_hands_off_and_removes_matching_error(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id, _final_history_session())
    page_key = make_page_error_key(
        session.session_id, session.phase, session.window_index, None
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, last_error_code, created_at, updated_at) "
                "VALUES (:source_id, :key, :session, :phase, :window, 1, :retry, "
                "'COLLECTOR_PARSING_ERROR', :now, :now)"
            ),
            {
                "source_id": source_id,
                "key": page_key,
                "session": session.session_id,
                "phase": session.phase,
                "window": session.window_index,
                "retry": "2026-01-10T00:00:00.000000Z",
                "now": "2026-01-10T00:00:00.000000Z",
            },
        )
    policy = replace(
        SyncPolicy(), execution=replace(SyncPolicy().execution, max_pages_per_run=1)
    )
    result = run_source_sync(
        inventory_engine,
        _collector(
            callback=lambda cursor: CollectorPage(
                (RawSourceRecord("retried-history", {"v": 1}),), None, False
            )
        ),
        decision=ScheduleDecision(
            source_id,
            ScheduleAction.RETRY_PAGE,
            session_id=session.session_id,
            page_error_key=page_key,
        ),
        policy=policy,
        clock=FakeClock(NOW),
        sleeper=FakeSleeper(),
    )

    assert result.more_pages is False
    assert result.session_pending is True
    with inventory_engine.connect() as connection:
        active = deserialize_active_sync_session(
            connection.execute(
                select(SourceSyncState.active_sync_session).where(
                    SourceSyncState.source_id == source_id
                )
            ).scalar_one()
        )
        remaining_errors = connection.execute(
            text("SELECT id FROM sync_page_errors WHERE source_id = :id"),
            {"id": source_id},
        ).all()
        record_ids = connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).all()
    assert active.phase == "initial_catchup"
    assert active.session_id == session.session_id
    assert remaining_errors == []
    assert len(record_ids) == 1


@pytest.mark.parametrize("changed_field", ["cursor", "session"])
def test_scheduled_fetch_rechecks_saved_plan_and_cursor_before_collector(
    inventory_engine, monkeypatch, changed_field
):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source_sync_state SET cursor = 'saved' WHERE source_id = :id"),
            {"id": source_id},
        )

    original_start = engine_module._start_source_run

    def acquire_then_change_state(*args, **kwargs):
        acquired = original_start(*args, **kwargs)
        with inventory_engine.begin() as connection:
            if changed_field == "cursor":
                connection.execute(
                    text(
                        "UPDATE source_sync_state SET cursor = 'foreign' "
                        "WHERE source_id = :id"
                    ),
                    {"id": source_id},
                )
            else:
                connection.execute(
                    text(
                        "UPDATE source_sync_state SET active_sync_session = :payload "
                        "WHERE source_id = :id"
                    ),
                    {
                        "payload": serialize_active_sync_session(session).replace(
                            "session-1", "foreign-session"
                        ),
                        "id": source_id,
                    },
                )
        return acquired

    monkeypatch.setattr(engine_module, "_start_source_run", acquire_then_change_state)
    calls = []

    with pytest.raises(SyncExecutionError):
        run_source_sync(
            inventory_engine,
            _collector(calls),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.CONTINUE_SESSION,
                session_id=session.session_id,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )

    assert calls == []
    with inventory_engine.connect() as connection:
        state = connection.execute(
            select(
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
    assert state == (None, None)


@pytest.mark.parametrize("payload_kind", ["malformed", "unsupported_version"])
def test_invalid_session_fails_closed_before_run_or_lease(
    inventory_engine, payload_kind
):
    source_id = _enable_nvd(inventory_engine)
    payload = (
        "{malformed"
        if payload_kind == "malformed"
        else serialize_active_sync_session(_active_session()).replace(
            '"version":1', '"version":999'
        )
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET active_sync_session = :payload "
                "WHERE source_id = :id"
            ),
            {"payload": payload, "id": source_id},
        )
    calls = []

    with pytest.raises(SyncStateConsistencyError):
        run_source_sync(
            inventory_engine,
            _collector(calls),
            decision=ScheduleDecision(
                source_id, ScheduleAction.CONTINUE_SESSION, session_id="s"
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )

    assert calls == []
    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []
        state = connection.execute(
            select(
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
                SourceSyncState.active_sync_session,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
    assert state == (None, None, payload)


def test_cursor_without_active_session_fails_closed(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source_sync_state SET cursor = 'orphan' WHERE source_id = :id"),
            {"id": source_id},
        )
    calls = []

    with pytest.raises(SyncStateConsistencyError):
        run_source_sync(
            inventory_engine,
            _collector(calls),
            decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )

    assert calls == []
    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []
        assert connection.execute(
            select(SourceSyncState.cursor, SourceSyncState.active_run_id).where(
                SourceSyncState.source_id == source_id
            )
        ).one() == ("orphan", None)


def test_session_creation_failure_rolls_back_run_and_lease(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER reject_new_active_session "
            "BEFORE UPDATE ON source_sync_state "
            "WHEN OLD.active_sync_session IS NULL "
            "AND NEW.active_sync_session IS NOT NULL "
            "BEGIN SELECT RAISE(ABORT, 'forced session persistence failure'); END"
        )

    with pytest.raises(IntegrityError):
        run_source_sync(
            inventory_engine,
            _collector(),
            decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )

    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []
        state = connection.execute(
            select(
                SourceSyncState.active_sync_session,
                SourceSyncState.cursor,
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
                SourceSyncState.consecutive_failures,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
    assert state == (None, None, None, None, 0)


def test_retry_page_requires_current_error_key_and_due_time(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    page_key = make_page_error_key(
        session.session_id, session.phase, session.window_index, None
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, last_error_code, created_at, updated_at) "
                "VALUES (:source_id, :key, :session, :phase, 0, 1, :retry, "
                "'COLLECTOR_PARSING_ERROR', :now, :now)"
            ),
            {
                "source_id": source_id,
                "key": page_key,
                "session": session.session_id,
                "phase": session.phase,
                "retry": "2026-01-10T00:00:00.000000Z",
                "now": "2026-01-10T00:00:00.000000Z",
            },
        )
    calls = []
    decision = ScheduleDecision(
        source_id,
        ScheduleAction.RETRY_PAGE,
        session_id=session.session_id,
        page_error_key=page_key,
    )
    result = run_source_sync(
        inventory_engine,
        _collector(calls),
        decision=decision,
        policy=replace(
            SyncPolicy(),
            execution=replace(SyncPolicy().execution, max_pages_per_run=1),
        ),
        clock=FakeClock(NOW),
    )
    assert result.status == "succeeded"
    assert calls == [None]
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT id FROM sync_page_errors WHERE source_id = :id"),
            {"id": source_id},
        ).all() == []


def test_retry_page_rejects_replaced_key_or_future_retry(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    actual_key = make_page_error_key(
        session.session_id, session.phase, session.window_index, None
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, created_at, updated_at) "
                "VALUES (:source_id, :key, :session, :phase, 0, 1, :retry, :now, :now)"
            ),
            {
                "source_id": source_id,
                "key": actual_key,
                "session": session.session_id,
                "phase": session.phase,
                "retry": "2026-01-10T00:01:00.000000Z",
                "now": "2026-01-10T00:00:00.000000Z",
            },
        )
    calls = []
    for key, clock in (("b" * 64, FakeClock(NOW)), (actual_key, FakeClock(NOW))):
        with pytest.raises(SyncStaleDecisionError):
            run_source_sync(
                inventory_engine,
                _collector(calls),
                decision=ScheduleDecision(
                    source_id,
                    ScheduleAction.RETRY_PAGE,
                    session_id=session.session_id,
                    page_error_key=key,
                ),
                policy=SyncPolicy(),
                clock=clock,
            )
    assert calls == []
    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []


def test_retry_page_fingerprint_must_match_the_cursor_sent_to_fetch(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    wrong_key = make_page_error_key(
        session.session_id, session.phase, session.window_index, "old-cursor"
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, created_at, updated_at) "
                "VALUES (:source_id, :key, :session, :phase, 0, 1, :retry, :now, :now)"
            ),
            {
                "source_id": source_id,
                "key": wrong_key,
                "session": session.session_id,
                "phase": session.phase,
                "retry": "2026-01-10T00:00:00.000000Z",
                "now": "2026-01-10T00:00:00.000000Z",
            },
        )
    calls = []
    with pytest.raises(SyncStaleDecisionError):
        run_source_sync(
            inventory_engine,
            _collector(calls),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.RETRY_PAGE,
                session_id=session.session_id,
                page_error_key=wrong_key,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
            sleeper=FakeSleeper(),
        )
    assert calls == []
    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []
        assert connection.execute(
            text("SELECT page_error_key FROM sync_page_errors WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == wrong_key


def test_retry_error_is_retained_when_page_persistence_fails(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    page_key = make_page_error_key(
        session.session_id, session.phase, session.window_index, None
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, created_at, updated_at) "
                "VALUES (:source_id, :key, :session, :phase, 0, 1, :retry, :now, :now)"
            ),
            {
                "source_id": source_id,
                "key": page_key,
                "session": session.session_id,
                "phase": session.phase,
                "retry": "2026-01-10T00:00:00.000000Z",
                "now": "2026-01-10T00:00:00.000000Z",
            },
        )
    page = CollectorPage((RawSourceRecord("broken", {"v": object()}),), None, False)
    with pytest.raises(SyncExecutionError):
        run_source_sync(
            inventory_engine,
            _collector(callback=lambda cursor: page),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.RETRY_PAGE,
                session_id=session.session_id,
                page_error_key=page_key,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
            sleeper=FakeSleeper(),
        )
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT page_error_key FROM sync_page_errors WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == page_key


def test_retry_error_delete_failure_rolls_back_records_and_cursor(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    page_key = make_page_error_key(
        session.session_id, session.phase, session.window_index, None
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, created_at, updated_at) "
                "VALUES (:source_id, :key, :session, :phase, 0, 1, :retry, :now, :now)"
            ),
            {
                "source_id": source_id,
                "key": page_key,
                "session": session.session_id,
                "phase": session.phase,
                "retry": "2026-01-10T00:00:00.000000Z",
                "now": "2026-01-10T00:00:00.000000Z",
            },
        )
        connection.exec_driver_sql(
            "CREATE TRIGGER reject_page_error_delete "
            "BEFORE DELETE ON sync_page_errors BEGIN "
            "SELECT RAISE(ABORT, 'test delete failure'); END"
        )

    page = CollectorPage(
        (RawSourceRecord("must-rollback", {"v": 1}),), "next", True
    )
    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(
            inventory_engine,
            _collector(callback=lambda cursor: page),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.RETRY_PAGE,
                session_id=session.session_id,
                page_error_key=page_key,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
            sleeper=FakeSleeper(),
        )

    assert error.value.error_code == "DATABASE_ERROR"
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).all() == []
        assert connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one() is None
        assert connection.execute(
            text("SELECT page_error_key FROM sync_page_errors WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == page_key


def test_cursor_change_after_fetch_rolls_back_retry_page_and_retains_error(
    inventory_engine,
):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    page_key = make_page_error_key(
        session.session_id, session.phase, session.window_index, None
    )
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO sync_page_errors "
                "(source_id, page_error_key, session_id, phase, window_index, "
                "failure_count, next_retry_at, created_at, updated_at) "
                "VALUES (:source_id, :key, :session, :phase, 0, 1, :retry, :now, :now)"
            ),
            {
                "source_id": source_id,
                "key": page_key,
                "session": session.session_id,
                "phase": session.phase,
                "retry": "2026-01-10T00:00:00.000000Z",
                "now": "2026-01-10T00:00:00.000000Z",
            },
        )

    def change_cursor_then_return_page(cursor):
        with inventory_engine.begin() as connection:
            connection.execute(
                text("UPDATE source_sync_state SET cursor = 'foreign' WHERE source_id = :id"),
                {"id": source_id},
            )
        return CollectorPage((RawSourceRecord("not-saved", {"v": 1}),), None, False)

    with pytest.raises(SyncStaleDecisionError):
        run_source_sync(
            inventory_engine,
            _collector(callback=change_cursor_then_return_page),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.RETRY_PAGE,
                session_id=session.session_id,
                page_error_key=page_key,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
            sleeper=FakeSleeper(),
        )

    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT id FROM source_record WHERE source_id = :id"),
            {"id": source_id},
        ).all() == []
        assert connection.execute(
            text("SELECT page_error_key FROM sync_page_errors WHERE source_id = :id"),
            {"id": source_id},
        ).scalar_one() == page_key
        assert connection.execute(
            select(SourceRun.status).where(SourceRun.source_id == source_id)
        ).scalar_one() == "succeeded"


def test_disabled_source_rejects_scheduled_action_before_run(inventory_engine):
    with inventory_engine.connect() as connection:
        source_id = connection.execute(
            select(Source.id).where(Source.code == "nvd")
        ).scalar_one()
    calls = []
    with pytest.raises(SyncSourceDisabledError):
        run_source_sync(
            inventory_engine,
            _collector(calls),
            decision=ScheduleDecision(source_id, ScheduleAction.START_INITIAL),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )
    assert calls == []
    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == []


def test_stale_decision_does_not_commit_expired_lease_takeover(inventory_engine):
    from security_agent.sync.lease import _start_source_run

    source_id = _enable_nvd(inventory_engine)
    old = _start_source_run(inventory_engine, "nvd", max_pages=1)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET lease_expires_at = "
                "'2000-01-01T00:00:00.000000Z' WHERE source_id = :id"
            ),
            {"id": source_id},
        )
    with pytest.raises(SyncStaleDecisionError):
        run_source_sync(
            inventory_engine,
            _collector(),
            decision=ScheduleDecision(source_id, ScheduleAction.START_INCREMENTAL),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )
    with inventory_engine.connect() as connection:
        state = connection.execute(
            select(SourceSyncState.active_run_id).where(
                SourceSyncState.source_id == source_id
            )
        ).scalar_one()
        run = connection.execute(
            select(SourceRun.status, SourceRun.finished_at).where(
                SourceRun.id == old.source_run_id
            )
        ).one()
        assert connection.execute(select(SourceRun.id)).all() == [(old.source_run_id,)]
    assert state == old.source_run_id
    assert run == ("running", None)


def test_needs_review_is_rechecked_before_next_fetch(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    calls = []

    def first_page(cursor):
        with inventory_engine.begin() as connection:
            connection.execute(
                text("UPDATE source_sync_state SET needs_review = 1 WHERE source_id = :id"),
                {"id": source_id},
            )
        return CollectorPage((), "next", True)

    with pytest.raises(SyncNeedsReviewError):
        run_source_sync(
            inventory_engine,
            _collector(calls, first_page),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.CONTINUE_SESSION,
                session_id=session.session_id,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
        )

    assert calls == [None]
    with inventory_engine.connect() as connection:
        state = connection.execute(
            select(
                SourceSyncState.needs_review,
                SourceSyncState.consecutive_failures,
                SourceSyncState.active_run_id,
                SourceSyncState.cursor,
            ).where(SourceSyncState.source_id == source_id)
        ).one()
        run = connection.execute(select(SourceRun.status, SourceRun.error_code)).one()
    assert state == (True, 0, None, "next")
    assert run == ("succeeded", None)


def test_needs_review_is_rechecked_before_network_retry(inventory_engine):
    source_id = _enable_nvd(inventory_engine)
    session = _save_session(inventory_engine, source_id)
    calls = []

    def fail_first(cursor):
        calls.append(cursor)
        raise CollectorNetworkError("temporary network issue")

    class ReviewDuringSleep:
        def sleep(self, seconds):
            with inventory_engine.begin() as connection:
                connection.execute(
                    text(
                        "UPDATE source_sync_state SET needs_review = 1 "
                        "WHERE source_id = :id"
                    ),
                    {"id": source_id},
                )

    with pytest.raises(SyncNeedsReviewError):
        run_source_sync(
            inventory_engine,
            _collector(callback=fail_first),
            decision=ScheduleDecision(
                source_id,
                ScheduleAction.CONTINUE_SESSION,
                session_id=session.session_id,
            ),
            policy=SyncPolicy(),
            clock=FakeClock(NOW),
            sleeper=ReviewDuringSleep(),
        )

    assert calls == [None]
