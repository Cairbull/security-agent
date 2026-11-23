from datetime import datetime, timezone

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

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
from security_agent.sources import store as source_store
from security_agent.sources.models import (
    Source,
    SourceRecord,
    SourceRecordRevision,
    SourceRun,
    SourceSyncState,
)
from security_agent.sync import (
    SyncConfigurationError,
    SyncExecutionError,
    SyncLeaseLostError,
    run_source_sync,
)
from security_agent.sync.engine import (
    _finalize_failure,
    _finalize_success,
)
from security_agent.sync.lease import _start_source_run


def _page(*records, cursor=None, more=False):
    return CollectorPage(records=tuple(records), next_cursor=cursor, has_more=more)


def _record(external_id, payload):
    return RawSourceRecord(external_record_id=external_id, payload=payload)


def _enable(engine):
    source_store.set_source_enabled(engine, "nvd", True)


def _source_id(connection):
    return connection.execute(select(Source.id).where(Source.code == "nvd")).scalar_one()


def _state(engine):
    with engine.connect() as connection:
        return connection.execute(
            select(
                SourceSyncState.status,
                SourceSyncState.cursor,
                SourceSyncState.active_run_id,
                SourceSyncState.lease_expires_at,
                SourceSyncState.consecutive_failures,
                SourceSyncState.last_success_at,
                SourceSyncState.last_error_code,
            ).where(SourceSyncState.source_id == _source_id(connection))
        ).one()


def _run(engine, run_id):
    with engine.connect() as connection:
        return connection.execute(
            select(
                SourceRun.status,
                SourceRun.finished_at,
                SourceRun.records_received,
                SourceRun.records_processed,
                SourceRun.records_created,
                SourceRun.records_updated,
                SourceRun.error_code,
            ).where(SourceRun.id == run_id)
        ).one()


def _stored_record_counts(engine):
    with engine.connect() as connection:
        source_id = _source_id(connection)
        records = connection.execute(
            select(SourceRecord.id).where(SourceRecord.source_id == source_id)
        ).all()
        revisions = connection.execute(
            select(SourceRecordRevision.id).where(
                SourceRecordRevision.source_id == source_id
            )
        ).all()
    return len(records), len(revisions)


class _CallbackCollector:
    source_code = "nvd"

    def __init__(self, callback):
        self.callback = callback
        self.cursors = []

    def fetch_page(self, cursor=None, context=None):
        self.cursors.append(cursor)
        return self.callback(cursor)


class _TrackingFakeCollector(FakeCollector):
    def __init__(self, source_code, pages):
        super().__init__(source_code, pages)
        self.cursors = []

    def fetch_page(self, cursor=None, context=None):
        self.cursors.append(cursor)
        return super().fetch_page(cursor, context)


def test_successful_single_page_finalizes_run_and_state(inventory_engine):
    _enable(inventory_engine)
    previous_success = "2025-01-01T00:00:00.000000Z"
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET consecutive_failures = 3, "
                "last_error_code = 'DATABASE_ERROR', last_success_at = :previous "
                "WHERE source_id = :source_id"
            ),
            {"previous": previous_success, "source_id": _source_id(connection)},
        )
    collector = FakeCollector("nvd", {None: _page(_record("one", {"v": 1}))})

    result = run_source_sync(inventory_engine, collector, max_pages=5)

    run = _run(inventory_engine, result.source_run_id)
    state = _state(inventory_engine)
    assert result.status == "succeeded"
    assert (result.records_received, result.records_processed) == (1, 1)
    assert result.records_created == 1 and result.records_updated == 0
    assert result.next_cursor is None and result.more_pages is False
    assert run[0] == "succeeded" and run[1] is not None and run[6] is None
    assert state[0] == "succeeded"
    assert state[2] is None and state[3] is None
    assert state[4] == 0 and state[6] is None
    assert state[5] != previous_success
    assert datetime.fromisoformat(run[1].replace("Z", "+00:00")).utcoffset() == timezone.utc.utcoffset(None)


def test_legacy_execution_accepts_cursor_only_collector_without_context(
    inventory_engine,
):
    _enable(inventory_engine)
    calls = []

    class CursorOnlyCollector:
        source_code = "nvd"

        def fetch_page(self, cursor=None):
            calls.append(cursor)
            return _page(_record("legacy", {"ok": True}))

    result = run_source_sync(inventory_engine, CursorOnlyCollector(), max_pages=1)

    assert result.status == "succeeded"
    assert calls == [None]
    assert result.session_pending is False


def test_mult_page_run_uses_saved_cursor_and_aggregates_counts(inventory_engine):
    _enable(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source_sync_state SET cursor = 'resume-A' WHERE source_id = :id"),
            {"id": _source_id(connection)},
        )
    collector = _TrackingFakeCollector(
        "nvd",
        {
            "resume-A": _page(_record("same", {"v": 1}), cursor="opaque B", more=True),
            "opaque B": _page(_record("same", {"v": 2})),
        },
    )

    result = run_source_sync(inventory_engine, collector, max_pages=3)

    assert collector.cursors == ["resume-A", "opaque B"]
    assert result.status == "succeeded"
    assert (result.records_received, result.records_processed) == (2, 2)
    assert (result.records_created, result.records_updated) == (1, 1)
    assert result.next_cursor is None and result.more_pages is False
    assert _state(inventory_engine)[1] is None


def test_empty_page_can_continue_and_bounded_batch_releases_lease(inventory_engine):
    _enable(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET cursor = 'first', last_success_at = 'old-success', "
                "consecutive_failures = 2, last_error_code = 'DATABASE_ERROR' "
                "WHERE source_id = :id"
            ),
            {"id": _source_id(connection)},
        )
    collector = _TrackingFakeCollector(
        "nvd", {"first": _page(cursor="second", more=True)}
    )

    bounded = run_source_sync(inventory_engine, collector, max_pages=1)

    state = _state(inventory_engine)
    run = _run(inventory_engine, bounded.source_run_id)
    assert collector.cursors == ["first"]
    assert bounded.status == "succeeded" and bounded.more_pages is True
    assert bounded.next_cursor == "second"
    assert bounded.session_pending is False
    assert state[0] == "succeeded" and state[1] == "second"
    assert state[2] is None and state[3] is None
    assert state[4] == 0 and state[5] == "old-success" and state[6] is None
    assert run[0] == "succeeded" and run[1] is not None

    resumed_collector = _TrackingFakeCollector("nvd", {"second": _page()})
    resumed = run_source_sync(inventory_engine, resumed_collector, max_pages=1)
    assert resumed_collector.cursors == ["second"]
    assert resumed.source_run_id != bounded.source_run_id
    assert resumed.status == "succeeded" and resumed.more_pages is False


@pytest.mark.parametrize("max_pages", [0, -1, True, 1.5, "2", None])
def test_run_rejects_invalid_max_pages_before_creating_run(inventory_engine, max_pages):
    _enable(inventory_engine)
    before = inventory_engine.connect()
    try:
        run_count = before.execute(select(SourceRun.id)).all()
    finally:
        before.close()

    with pytest.raises(SyncConfigurationError):
        run_source_sync(
            inventory_engine,
            FakeCollector("nvd", {None: _page()}),
            max_pages=max_pages,
        )

    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRun.id)).all() == run_count


@pytest.mark.parametrize(
    "initial_cursor,pages,expected_calls,expected_records",
    [
        (
            "A",
            {
                "A": _page(_record("repeat-A", {}), cursor="A", more=True),
            },
            ["A"],
            0,
        ),
        (
            "A",
            {
                "A": _page(_record("saved-A", {}), cursor="B", more=True),
                "B": _page(_record("repeat-B", {}), cursor="B", more=True),
            },
            ["A", "B"],
            1,
        ),
    ],
)
def test_cursor_cycle_is_rejected_before_repeating_page_is_persisted(
    inventory_engine, initial_cursor, pages, expected_calls, expected_records
):
    _enable(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source_sync_state SET cursor = :cursor WHERE source_id = :id"),
            {"cursor": initial_cursor, "id": _source_id(connection)},
        )
    collector = _TrackingFakeCollector("nvd", pages)

    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(inventory_engine, collector, max_pages=5)

    assert error.value.error_code == "CURSOR_CYCLE"
    assert collector.cursors == expected_calls
    assert _stored_record_counts(inventory_engine)[0] == expected_records
    assert _state(inventory_engine)[0] == "failed"


@pytest.mark.parametrize(
    "exception_type,error_code",
    [
        (CollectorNetworkError, "COLLECTOR_NETWORK_ERROR"),
        (CollectorTimeoutError, "COLLECTOR_TIMEOUT_ERROR"),
        (CollectorRateLimitError, "COLLECTOR_RATE_LIMIT_ERROR"),
        (CollectorResponseError, "COLLECTOR_RESPONSE_ERROR"),
        (CollectorParsingError, "COLLECTOR_PARSING_ERROR"),
        (CollectorCursorError, "COLLECTOR_CURSOR_ERROR"),
    ],
)
def test_collector_errors_map_and_finalize_once(
    inventory_engine, exception_type, error_code
):
    _enable(inventory_engine)
    collector = FakeCollector(
        "nvd", {None: FakeFailure(exception_type, "controlled test failure")}
    )

    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(inventory_engine, collector, max_pages=1)

    run_id = error.value.source_run_id
    assert error.value.error_code == error_code
    assert isinstance(error.value.__cause__, exception_type)
    assert error.value.finalization_error is None
    assert _run(inventory_engine, run_id)[0] == "failed"
    assert _state(inventory_engine)[4] == 1
    assert _state(inventory_engine)[2:4] == (None, None)


def test_failure_after_committed_page_keeps_checkpoint_and_records(inventory_engine):
    _enable(inventory_engine)
    collector = _TrackingFakeCollector(
        "nvd",
        {
            None: _page(_record("saved", {"v": 1}), cursor="checkpoint", more=True),
            "checkpoint": FakeFailure(CollectorTimeoutError, "timeout"),
        },
    )

    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(inventory_engine, collector, max_pages=3)

    state = _state(inventory_engine)
    run = _run(inventory_engine, error.value.source_run_id)
    assert error.value.error_code == "COLLECTOR_TIMEOUT_ERROR"
    assert collector.cursors == [None, "checkpoint"]
    assert state[0] == "failed" and state[1] == "checkpoint"
    assert state[4] == 1
    assert (run[2], run[3], run[4], run[5]) == (1, 1, 1, 0)
    assert _stored_record_counts(inventory_engine) == (1, 1)


def test_invalid_page_is_finalized_as_controlled_failure(inventory_engine):
    _enable(inventory_engine)
    collector = _CallbackCollector(lambda cursor: object())

    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(inventory_engine, collector, max_pages=1)

    assert error.value.error_code == "INVALID_COLLECTOR_PAGE"
    assert _state(inventory_engine)[0] == "failed"
    assert _state(inventory_engine)[4] == 1


def test_unexpected_collector_exception_maps_to_internal_error(inventory_engine):
    _enable(inventory_engine)
    unexpected = RuntimeError("unexpected test failure")

    def raise_unexpected(cursor):
        raise unexpected

    collector = _CallbackCollector(raise_unexpected)

    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(inventory_engine, collector, max_pages=1)

    assert error.value.error_code == "SYNC_INTERNAL_ERROR"
    assert error.value.__cause__ is unexpected
    assert _state(inventory_engine)[0] == "failed"


@pytest.mark.parametrize("finalizer", [_finalize_success, _finalize_failure])
def test_finalization_database_failure_rolls_back_both_rows(inventory_engine, finalizer):
    _enable(inventory_engine)
    acquired = _start_source_run(inventory_engine, "nvd", max_pages=1)
    with inventory_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER reject_sync_state_finalization "
            "BEFORE UPDATE OF status ON source_sync_state "
            "WHEN NEW.status IN ('succeeded', 'failed') BEGIN "
            "SELECT RAISE(ABORT, 'injected finalization failure'); END"
        )

    with pytest.raises(IntegrityError):
        if finalizer is _finalize_success:
            finalizer(
                inventory_engine,
                source_id=acquired.source_id,
                source_run_id=acquired.source_run_id,
                pagination_complete=True,
            )
        else:
            finalizer(
                inventory_engine,
                source_id=acquired.source_id,
                source_run_id=acquired.source_run_id,
                error_code="DATABASE_ERROR",
            )

    assert _run(inventory_engine, acquired.source_run_id)[0] == "running"
    state = _state(inventory_engine)
    assert state[0] == "running"
    assert state[2] == acquired.source_run_id and state[3] is not None
    assert state[4] == 0


def test_disabled_before_fetch_uses_dedicated_finalizer(inventory_engine, monkeypatch):
    import security_agent.sync.engine as sync_engine

    _enable(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET cursor = 'saved-cursor', "
                "last_success_at = 'previous-success', consecutive_failures = 3 "
                "WHERE source_id = :id"
            ),
            {"id": _source_id(connection)},
        )
    original_start = sync_engine._start_source_run

    def start_then_disable(engine, source_code, *, max_pages):
        acquired = original_start(engine, source_code, max_pages=max_pages)
        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_sync_state SET last_success_at = 'previous-success', "
                    "consecutive_failures = 3 WHERE source_id = :id"
                ),
                {"id": acquired.source_id},
            )
        source_store.set_source_enabled(engine, source_code, False)
        return acquired

    monkeypatch.setattr(sync_engine, "_start_source_run", start_then_disable)
    calls = []
    collector = _CallbackCollector(lambda cursor: calls.append(cursor) or _page())

    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(inventory_engine, collector, max_pages=1)

    assert error.value.error_code == "SOURCE_DISABLED"
    assert calls == []
    state = _state(inventory_engine)
    run_id = error.value.source_run_id
    assert _run(inventory_engine, run_id)[0] == "failed"
    assert state[0] == "failed" and state[2:4] == (None, None)
    assert state[1] == "saved-cursor"
    assert state[4] == 3 and state[5] == "previous-success"
    assert state[6] == "SOURCE_DISABLED"


def test_disabled_during_fetch_persists_current_page_and_does_not_fetch_again(
    inventory_engine,
):
    _enable(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET consecutive_failures = 2, "
                "last_success_at = 'prior-success' WHERE source_id = :id"
            ),
            {"id": _source_id(connection)},
        )

    def disable_during_fetch(cursor):
        source_store.set_source_enabled(inventory_engine, "nvd", False)
        return _page(_record("fetched-before-disable", {"ok": True}), cursor="next", more=True)

    collector = _CallbackCollector(disable_during_fetch)
    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(inventory_engine, collector, max_pages=3)

    assert error.value.error_code == "SOURCE_DISABLED"
    assert collector.cursors == [None]
    assert _stored_record_counts(inventory_engine) == (1, 1)
    state = _state(inventory_engine)
    assert state[0] == "failed" and state[1] == "next"
    assert state[2:4] == (None, None)
    assert state[4] == 2 and state[5] == "prior-success"


def test_takeover_during_fetch_fences_old_owner_before_persistence(inventory_engine):
    _enable(inventory_engine)
    takeover = {}

    def expire_take_over_and_return(cursor):
        with inventory_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_sync_state SET lease_expires_at = '2000-01-01T00:00:00.000000Z' "
                    "WHERE source_id = :id"
                ),
                {"id": _source_id(connection)},
            )
        takeover["new"] = _start_source_run(inventory_engine, "nvd", max_pages=1)
        return _page(_record("must-not-save", {}))

    collector = _CallbackCollector(expire_take_over_and_return)
    with pytest.raises(SyncLeaseLostError):
        run_source_sync(inventory_engine, collector, max_pages=1)

    assert collector.cursors == [None]
    assert _stored_record_counts(inventory_engine) == (0, 0)
    assert _state(inventory_engine)[2] == takeover["new"].source_run_id


def test_expiry_during_fetch_rejects_returned_page_without_takeover(inventory_engine):
    _enable(inventory_engine)

    def expire_and_return(cursor):
        with inventory_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_sync_state SET lease_expires_at = '2000-01-01T00:00:00.000000Z' "
                    "WHERE source_id = :id"
                ),
                {"id": _source_id(connection)},
            )
        return _page(_record("expired-response", {}))

    with pytest.raises(SyncLeaseLostError):
        run_source_sync(
            inventory_engine,
            _CallbackCollector(expire_and_return),
            max_pages=1,
        )

    assert _stored_record_counts(inventory_engine) == (0, 0)
    assert _state(inventory_engine)[0] == "running"


def test_expired_lease_without_takeover_cannot_failure_finalize(inventory_engine):
    _enable(inventory_engine)

    def expire_and_fail(cursor):
        with inventory_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE source_sync_state SET lease_expires_at = '2000-01-01T00:00:00.000000Z' "
                    "WHERE source_id = :id"
                ),
                {"id": _source_id(connection)},
            )
        raise CollectorTimeoutError("fetch timed out")

    collector = _CallbackCollector(expire_and_fail)
    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(inventory_engine, collector, max_pages=1)

    assert error.value.error_code == "COLLECTOR_TIMEOUT_ERROR"
    assert isinstance(error.value.__cause__, CollectorTimeoutError)
    assert isinstance(error.value.finalization_error, SyncLeaseLostError)
    state = _state(inventory_engine)
    assert state[0] == "running" and state[2] == error.value.source_run_id
    assert state[4] == 0
    assert _run(inventory_engine, error.value.source_run_id)[0] == "running"


def test_failure_finalization_error_is_secondary_and_preserves_original(
    inventory_engine, monkeypatch
):
    import security_agent.sync.engine as sync_engine

    _enable(inventory_engine)
    collector = FakeCollector(
        "nvd", {None: FakeFailure(CollectorTimeoutError, "timeout")}
    )
    finalization_error = RuntimeError("injected finalization failure")

    def fail_finalization(*args, **kwargs):
        raise finalization_error

    monkeypatch.setattr(sync_engine, "_finalize_failure", fail_finalization)
    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(inventory_engine, collector, max_pages=1)

    assert error.value.error_code == "COLLECTOR_TIMEOUT_ERROR"
    assert isinstance(error.value.__cause__, CollectorTimeoutError)
    assert error.value.finalization_error is finalization_error
    assert _run(inventory_engine, error.value.source_run_id)[0] == "running"
    assert _state(inventory_engine)[2] == error.value.source_run_id


def test_finalizers_require_current_unexpired_lease(inventory_engine):
    _enable(inventory_engine)
    acquired = _start_source_run(inventory_engine, "nvd", max_pages=1)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET lease_expires_at = '2000-01-01T00:00:00.000000Z' "
                "WHERE source_id = :id"
            ),
            {"id": acquired.source_id},
        )

    with pytest.raises(SyncLeaseLostError):
        _finalize_success(
            inventory_engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            pagination_complete=True,
        )
    with pytest.raises(SyncLeaseLostError):
        _finalize_failure(
            inventory_engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            error_code="DATABASE_ERROR",
        )

    assert _run(inventory_engine, acquired.source_run_id)[0] == "running"
    assert _state(inventory_engine)[2] == acquired.source_run_id


def test_success_disabled_and_failure_paths_do_not_double_finalize(
    inventory_engine, monkeypatch
):
    import security_agent.sync.engine as sync_engine

    _enable(inventory_engine)
    original_failure_finalizer = sync_engine._finalize_failure
    called = []

    def track_failure(*args, **kwargs):
        called.append(True)
        return original_failure_finalizer(*args, **kwargs)

    monkeypatch.setattr(sync_engine, "_finalize_failure", track_failure)
    def disable_and_return_page(cursor):
        source_store.set_source_enabled(inventory_engine, "nvd", False)
        return _page(_record("saved", {}))

    collector = _CallbackCollector(disable_and_return_page)
    with pytest.raises(SyncExecutionError) as error:
        run_source_sync(inventory_engine, collector, max_pages=2)

    assert error.value.error_code == "SOURCE_DISABLED"
    assert called == []
    assert _run(inventory_engine, error.value.source_run_id)[0] == "failed"
