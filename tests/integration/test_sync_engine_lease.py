from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError

from security_agent.db import create_sqlite_engine
from security_agent.sources import store as source_store
from security_agent.sources.models import Source, SourceRun, SourceSyncState
from security_agent.sources.store import SourceNotFoundError
from security_agent.sync import (
    SyncAlreadyRunningError,
    SyncConfigurationError,
    SyncLeaseLostError,
    SyncSourceDisabledError,
    SyncStateConsistencyError,
)
from security_agent.sync.lease import (
    _begin_immediate,
    _start_source_run,
    _verify_lease,
)


def _source_id(connection, source_code="nvd"):
    return connection.execute(
        select(Source.id).where(Source.code == source_code)
    ).scalar_one()


def _enable_source(engine, source_code="nvd"):
    source_store.set_source_enabled(engine, source_code, True)


def _run_count(engine, source_code="nvd"):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT count(*) FROM source_run "
                "WHERE source_id = (SELECT id FROM source WHERE code = :code)"
            ),
            {"code": source_code},
        ).scalar_one()


def _state(engine, source_code="nvd"):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT status, last_attempt_at, last_success_at, cursor, "
                "last_error_code, consecutive_failures, updated_at, active_run_id, "
                "lease_expires_at FROM source_sync_state "
                "WHERE source_id = (SELECT id FROM source WHERE code = :code)"
            ),
            {"code": source_code},
        ).one()


def _insert_run(connection, source_id, *, status="running"):
    now = "2026-01-01T00:00:00.000000Z"
    return connection.execute(
        SourceRun.__table__.insert()
        .values(
            source_id=source_id,
            started_at=now,
            finished_at=None if status == "running" else now,
            status=status,
        )
        .returning(SourceRun.id)
    ).scalar_one()


def _attach_lease(connection, source_id, run_id, *, expires_at, failures=0):
    connection.execute(
        text(
            "UPDATE source_sync_state SET status = 'running', active_run_id = :run_id, "
            "lease_expires_at = :expires_at, consecutive_failures = :failures, "
            "cursor = 'saved-cursor', last_success_at = 'previous-success', "
            "updated_at = 'before-takeover' WHERE source_id = :source_id"
        ),
        {
            "run_id": run_id,
            "expires_at": expires_at,
            "failures": failures,
            "source_id": source_id,
        },
    )


def test_start_creates_run_and_five_minute_lease(inventory_engine):
    _enable_source(inventory_engine)

    acquired = _start_source_run(inventory_engine, "nvd", max_pages=2)

    state = _state(inventory_engine)
    with inventory_engine.connect() as connection:
        run = connection.execute(
            select(
                SourceRun.status,
                SourceRun.started_at,
                SourceRun.finished_at,
                SourceRun.records_received,
                SourceRun.records_processed,
                SourceRun.records_created,
                SourceRun.records_updated,
            ).where(SourceRun.id == acquired.source_run_id)
        ).one()

    started_at = datetime.fromisoformat(run.started_at.replace("Z", "+00:00"))
    expiry = datetime.fromisoformat(acquired.lease_expires_at.replace("Z", "+00:00"))
    assert run == ("running", state.last_attempt_at, None, 0, 0, 0, 0)
    assert acquired.source_id > 0
    assert state.status == "running"
    assert state.active_run_id == acquired.source_run_id
    assert state.last_attempt_at == state.updated_at
    assert state.lease_expires_at == acquired.lease_expires_at
    assert acquired.cursor is None
    assert expiry - started_at == timedelta(minutes=5)
    assert started_at.utcoffset() == timezone.utc.utcoffset(None)
    assert expiry.utcoffset() == timezone.utc.utcoffset(None)


def test_start_preserves_existing_cursor_and_legacy_running_without_lease(
    inventory_engine,
):
    _enable_source(inventory_engine)
    with inventory_engine.begin() as connection:
        source_id = _source_id(connection)
        connection.execute(
            text(
                "UPDATE source_sync_state SET status = 'running', cursor = 'resume-here', "
                "consecutive_failures = 3 WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        )

    acquired = _start_source_run(inventory_engine, "nvd", max_pages=1)

    state = _state(inventory_engine)
    assert acquired.cursor == "resume-here"
    assert state.status == "running"
    assert state.active_run_id == acquired.source_run_id
    assert state.consecutive_failures == 3


def test_start_rejects_missing_source_without_creating_run(inventory_engine):
    before = _run_count(inventory_engine)

    with pytest.raises(SourceNotFoundError):
        _start_source_run(inventory_engine, "not-registered", max_pages=1)

    assert _run_count(inventory_engine) == before


def test_start_rejects_disabled_source_without_creating_run(inventory_engine):
    before = _run_count(inventory_engine)

    with pytest.raises(SyncSourceDisabledError):
        _start_source_run(inventory_engine, "nvd", max_pages=1)

    assert _run_count(inventory_engine) == before
    assert _state(inventory_engine).active_run_id is None


@pytest.mark.parametrize("max_pages", [0, -1, True, 1.5, "2", None])
def test_start_rejects_invalid_max_pages_before_creating_run(
    inventory_engine, max_pages
):
    _enable_source(inventory_engine)
    before = _run_count(inventory_engine)

    with pytest.raises(SyncConfigurationError):
        _start_source_run(inventory_engine, "nvd", max_pages=max_pages)

    assert _run_count(inventory_engine) == before
    assert _state(inventory_engine).active_run_id is None


@pytest.mark.parametrize("source_code", ["", " ", None, 1])
def test_start_rejects_invalid_source_code_before_creating_run(
    inventory_engine, source_code
):
    _enable_source(inventory_engine)
    before = _run_count(inventory_engine)

    with pytest.raises(SyncConfigurationError):
        _start_source_run(inventory_engine, source_code, max_pages=1)

    assert _run_count(inventory_engine) == before


def test_active_lease_rejects_second_start_without_changing_owner(inventory_engine):
    _enable_source(inventory_engine)
    first = _start_source_run(inventory_engine, "nvd", max_pages=1)
    state_before = _state(inventory_engine)
    count_before = _run_count(inventory_engine)

    with pytest.raises(SyncAlreadyRunningError):
        _start_source_run(inventory_engine, "nvd", max_pages=1)

    assert _state(inventory_engine) == state_before
    assert _run_count(inventory_engine) == count_before
    assert _state(inventory_engine).active_run_id == first.source_run_id


def test_expired_running_lease_is_taken_over_once_and_preserves_checkpoint(
    inventory_engine,
):
    _enable_source(inventory_engine)
    with inventory_engine.begin() as connection:
        source_id = _source_id(connection)
        old_run_id = _insert_run(connection, source_id)
        _attach_lease(
            connection,
            source_id,
            old_run_id,
            expires_at="2000-01-01T00:00:00.000000Z",
            failures=2,
        )

    acquired = _start_source_run(inventory_engine, "nvd", max_pages=1)

    state = _state(inventory_engine)
    with inventory_engine.connect() as connection:
        old_run = connection.execute(
            select(SourceRun.status, SourceRun.finished_at, SourceRun.error_code).where(
                SourceRun.id == old_run_id
            )
        ).one()
    finished_at = datetime.fromisoformat(old_run.finished_at.replace("Z", "+00:00"))
    assert old_run.status == "failed"
    assert old_run.error_code == "RUN_INTERRUPTED"
    assert finished_at.utcoffset() == timezone.utc.utcoffset(None)
    assert state.active_run_id == acquired.source_run_id
    assert acquired.source_run_id != old_run_id
    assert state.lease_expires_at == acquired.lease_expires_at
    assert state.consecutive_failures == 3
    assert state.cursor == "saved-cursor"
    assert state.last_success_at == "previous-success"
    assert state.last_error_code == "RUN_INTERRUPTED"


@pytest.mark.parametrize("old_status", ["failed", "succeeded"])
def test_expired_lease_with_finished_run_does_not_increment_failures(
    inventory_engine, old_status
):
    _enable_source(inventory_engine)
    with inventory_engine.begin() as connection:
        source_id = _source_id(connection)
        old_run_id = _insert_run(connection, source_id, status=old_status)
        _attach_lease(
            connection,
            source_id,
            old_run_id,
            expires_at="2000-01-01T00:00:00.000000Z",
            failures=4,
        )
        connection.execute(
            update(SourceSyncState)
            .where(SourceSyncState.source_id == source_id)
            .values(last_error_code="OLD_ERROR")
        )

    acquired = _start_source_run(inventory_engine, "nvd", max_pages=1)

    state = _state(inventory_engine)
    with inventory_engine.connect() as connection:
        old_run = connection.execute(
            select(SourceRun.status, SourceRun.error_code).where(
                SourceRun.id == old_run_id
            )
        ).one()
    assert old_run == (old_status, None)
    assert state.active_run_id == acquired.source_run_id
    assert state.consecutive_failures == 4
    assert state.last_error_code == "OLD_ERROR"
    assert state.cursor == "saved-cursor"
    assert state.last_success_at == "previous-success"


def test_unexpired_lease_with_finished_run_is_consistency_error_and_unchanged(
    inventory_engine,
):
    _enable_source(inventory_engine)
    with inventory_engine.begin() as connection:
        source_id = _source_id(connection)
        finished_run_id = _insert_run(connection, source_id, status="failed")
        _attach_lease(
            connection,
            source_id,
            finished_run_id,
            expires_at="2999-01-01T00:00:00.000000Z",
            failures=2,
        )
    state_before = _state(inventory_engine)
    count_before = _run_count(inventory_engine)

    with pytest.raises(SyncStateConsistencyError):
        _start_source_run(inventory_engine, "nvd", max_pages=1)

    assert _state(inventory_engine) == state_before
    assert _run_count(inventory_engine) == count_before


def test_current_owner_passes_fencing_check_on_callers_connection(inventory_engine):
    _enable_source(inventory_engine)
    acquired = _start_source_run(inventory_engine, "nvd", max_pages=1)

    with _begin_immediate(inventory_engine) as connection:
        _verify_lease(
            connection,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
        )


def test_fencing_rejects_use_without_caller_transaction(inventory_engine):
    _enable_source(inventory_engine)
    acquired = _start_source_run(inventory_engine, "nvd", max_pages=1)

    with inventory_engine.connect() as connection:
        with pytest.raises(SyncConfigurationError):
            _verify_lease(
                connection,
                source_id=acquired.source_id,
                source_run_id=acquired.source_run_id,
            )


def test_old_owner_fails_fencing_after_takeover(inventory_engine):
    _enable_source(inventory_engine)
    old = _start_source_run(inventory_engine, "nvd", max_pages=1)
    with inventory_engine.begin() as connection:
        connection.execute(
            update(SourceSyncState)
            .where(SourceSyncState.source_id == old.source_id)
            .values(lease_expires_at="2000-01-01T00:00:00.000000Z")
        )

    new = _start_source_run(inventory_engine, "nvd", max_pages=1)

    with _begin_immediate(inventory_engine) as connection:
        with pytest.raises(SyncLeaseLostError):
            _verify_lease(
                connection,
                source_id=old.source_id,
                source_run_id=old.source_run_id,
            )
    assert _state(inventory_engine).active_run_id == new.source_run_id


def test_fencing_rejects_run_from_another_source(inventory_engine):
    _enable_source(inventory_engine)
    acquired = _start_source_run(inventory_engine, "nvd", max_pages=1)
    with inventory_engine.connect() as connection:
        other_source_id = _source_id(connection, "cisa_kev")

    with _begin_immediate(inventory_engine) as connection:
        with pytest.raises(SyncLeaseLostError):
            _verify_lease(
                connection,
                source_id=other_source_id,
                source_run_id=acquired.source_run_id,
            )


def test_fencing_rejects_non_running_run(inventory_engine):
    _enable_source(inventory_engine)
    acquired = _start_source_run(inventory_engine, "nvd", max_pages=1)
    with inventory_engine.begin() as connection:
        connection.execute(
            update(SourceRun)
            .where(SourceRun.id == acquired.source_run_id)
            .values(status="failed", finished_at="2026-01-01T00:00:00Z")
        )

    with _begin_immediate(inventory_engine) as connection:
        with pytest.raises(SyncLeaseLostError):
            _verify_lease(
                connection,
                source_id=acquired.source_id,
                source_run_id=acquired.source_run_id,
            )


def test_fencing_rejects_expired_lease(inventory_engine):
    _enable_source(inventory_engine)
    acquired = _start_source_run(inventory_engine, "nvd", max_pages=1)
    with inventory_engine.begin() as connection:
        connection.execute(
            update(SourceSyncState)
            .where(SourceSyncState.source_id == acquired.source_id)
            .values(lease_expires_at="2000-01-01T00:00:00.000000Z")
        )

    with _begin_immediate(inventory_engine) as connection:
        with pytest.raises(SyncLeaseLostError):
            _verify_lease(
                connection,
                source_id=acquired.source_id,
                source_run_id=acquired.source_run_id,
            )


def test_takeover_error_rolls_back_old_run_and_lease(inventory_engine):
    _enable_source(inventory_engine)
    with inventory_engine.begin() as connection:
        source_id = _source_id(connection)
        old_run_id = _insert_run(connection, source_id)
        _attach_lease(
            connection,
            source_id,
            old_run_id,
            expires_at="2000-01-01T00:00:00.000000Z",
            failures=1,
        )
        connection.execute(
            text(
                "CREATE TRIGGER fail_new_source_run BEFORE INSERT ON source_run "
                "BEGIN SELECT RAISE(ABORT, 'injected start failure'); END"
            )
        )

    with pytest.raises(IntegrityError, match="injected start failure"):
        _start_source_run(inventory_engine, "nvd", max_pages=1)

    state = _state(inventory_engine)
    with inventory_engine.connect() as connection:
        old_run = connection.execute(
            select(SourceRun.status, SourceRun.finished_at, SourceRun.error_code).where(
                SourceRun.id == old_run_id
            )
        ).one()
    assert old_run == ("running", None, None)
    assert state.active_run_id == old_run_id
    assert state.lease_expires_at == "2000-01-01T00:00:00.000000Z"
    assert state.consecutive_failures == 1


def test_two_engines_cannot_acquire_same_source_lease_concurrently(
    inventory_database,
):
    first_engine = create_sqlite_engine(inventory_database)
    second_engine = create_sqlite_engine(inventory_database)
    try:
        _enable_source(first_engine)
        start_barrier = Barrier(2)

        def attempt(engine):
            start_barrier.wait()
            try:
                return _start_source_run(engine, "nvd", max_pages=1)
            except SyncAlreadyRunningError:
                return "already-running"

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(attempt, first_engine)
            second = executor.submit(attempt, second_engine)
            results = [first.result(timeout=10), second.result(timeout=10)]

        assert sum(result == "already-running" for result in results) == 1
        assert sum(result != "already-running" for result in results) == 1
        assert _run_count(first_engine) == 1
        assert _state(first_engine).active_run_id is not None
    finally:
        first_engine.dispose()
        second_engine.dispose()
