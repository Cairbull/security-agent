from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text

from security_agent.collectors.contracts import CollectorPage, RawSourceRecord
from security_agent.sources import store as source_store
from security_agent.sources.models import (
    Source,
    SourceRecord,
    SourceRecordRevision,
    SourceRun,
    SourceSyncState,
)
from security_agent.sources.record_store import SourceRecordValidationError
from security_agent.sync import (
    SyncExecutionError,
    SyncLeaseLostError,
    SyncStateConsistencyError,
)
from security_agent.sync.lease import _start_source_run
from security_agent.sync.engine import _persist_page


def _start(engine):
    source_store.set_source_enabled(engine, "nvd", True)
    return _start_source_run(engine, "nvd", max_pages=10)


def _page(*records, cursor=None, more=False):
    return CollectorPage(records=tuple(records), next_cursor=cursor, has_more=more)


def _record(external_id, payload, **metadata):
    return RawSourceRecord(external_record_id=external_id, payload=payload, **metadata)


def _snapshot(engine, run_id):
    with engine.connect() as connection:
        run = connection.execute(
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
        state = connection.execute(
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
        record_count = connection.execute(
            select(SourceRecord.id).where(SourceRecord.source_id == _source_id(connection))
        ).all()
        revision_count = connection.execute(
            select(SourceRecordRevision.id).where(
                SourceRecordRevision.source_id == _source_id(connection)
            )
        ).all()
    return run, state, len(record_count), len(revision_count)


def _source_id(connection):
    return connection.execute(select(Source.id).where(Source.code == "nvd")).scalar_one()


def test_persists_new_record_and_checkpoints_cursor(inventory_engine):
    acquired = _start(inventory_engine)

    result = _persist_page(
        inventory_engine,
        source_id=acquired.source_id,
        source_run_id=acquired.source_run_id,
        source_code="nvd",
        page=_page(_record("CVE-1", {"title": "héllo"}), cursor=" next ", more=True),
    )

    run, state, records, revisions = _snapshot(inventory_engine, acquired.source_run_id)
    assert result.records_received == result.records_processed == result.records_created == 1
    assert result.records_updated == 0
    assert result.source_enabled is True
    assert result.run_finished is False
    assert run[0] == "running"
    assert (run[2], run[3], run[4], run[5]) == (1, 1, 1, 0)
    assert state[0] == "running"
    assert state[1] == " next "
    assert state[2] == acquired.source_run_id
    assert datetime.fromisoformat(state[3].replace("Z", "+00:00")) > datetime.now(timezone.utc)
    assert records == revisions == 1
    with inventory_engine.connect() as connection:
        stored_payload = connection.execute(
            select(SourceRecordRevision.payload_json)
        ).scalar_one()
    assert stored_payload == '{"title":"héllo"}'


def test_updated_and_unchanged_records_have_distinct_deltas(inventory_engine):
    acquired = _start(inventory_engine)
    for payload, expected, more in (
        ({"v": 1}, (1, 0), True),
        ({"v": 2}, (0, 1), True),
        ({"v": 2}, (0, 0), False),
    ):
        result = _persist_page(
            inventory_engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code="nvd",
            page=_page(
                _record("CVE-1", payload),
                cursor="next" if more else None,
                more=more,
            ),
        )
        assert (result.records_created, result.records_updated) == expected
        assert result.records_processed == 1
    run, state, records, revisions = _snapshot(inventory_engine, acquired.source_run_id)
    assert (run[2], run[3], run[4], run[5]) == (3, 3, 1, 1)
    assert state[1] is None
    assert records == 1
    assert revisions == 2


def test_mixed_page_counts_created_updated_and_unchanged(inventory_engine):
    acquired = _start(inventory_engine)
    _persist_page(
        inventory_engine,
        source_id=acquired.source_id,
        source_run_id=acquired.source_run_id,
        source_code="nvd",
        page=_page(_record("existing", {"v": 1})),
    )
    _persist_page(
        inventory_engine,
        source_id=acquired.source_id,
        source_run_id=acquired.source_run_id,
        source_code="nvd",
        page=_page(_record("existing", {"v": 2})),
    )

    result = _persist_page(
        inventory_engine,
        source_id=acquired.source_id,
        source_run_id=acquired.source_run_id,
        source_code="nvd",
        page=_page(
            _record("new", {"v": 1}),
            _record("existing", {"v": 2}),
            _record("existing", {"v": 3}),
            cursor="mixed-cursor",
            more=True,
        ),
    )

    assert (result.records_received, result.records_processed) == (3, 3)
    assert (result.records_created, result.records_updated) == (1, 1)
    run, state, records, revisions = _snapshot(inventory_engine, acquired.source_run_id)
    assert (run[2], run[3], run[4], run[5]) == (5, 5, 2, 2)
    assert state[1] == "mixed-cursor"
    assert records == 2
    assert revisions == 4


@pytest.mark.parametrize("page", [_page(), _page(cursor="empty-next", more=True)])
def test_empty_pages_are_valid_and_checkpoint_when_more(inventory_engine, page):
    acquired = _start(inventory_engine)

    result = _persist_page(
        inventory_engine,
        source_id=acquired.source_id,
        source_run_id=acquired.source_run_id,
        source_code="nvd",
        page=page,
    )

    run, state, records, revisions = _snapshot(inventory_engine, acquired.source_run_id)
    assert (result.records_received, result.records_processed) == (0, 0)
    assert state[1] == ("empty-next" if page.has_more else None)
    assert (run[2], run[3], run[4], run[5]) == (0, 0, 0, 0)
    assert records == revisions == 0


@pytest.mark.parametrize(
    "payload",
    [
        {"value": float("nan")},
        {"value": float("inf")},
        {"value": object()},
        {"value": "\ud800"},
    ],
)
def test_invalid_payload_serialization_fails_before_transaction(inventory_engine, payload):
    acquired = _start(inventory_engine)
    before = _snapshot(inventory_engine, acquired.source_run_id)

    with pytest.raises(SyncExecutionError) as error:
        _persist_page(
            inventory_engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code="nvd",
            page=_page(_record("bad", payload)),
        )

    assert error.value.error_code == "SOURCE_RECORD_INVALID"
    assert _snapshot(inventory_engine, acquired.source_run_id) == before


def test_mutated_invalid_page_is_rejected(inventory_engine):
    acquired = _start(inventory_engine)
    malformed = _page(_record("ok", {}))
    object.__setattr__(malformed, "records", [malformed.records[0]])

    with pytest.raises(SyncExecutionError) as error:
        _persist_page(
            inventory_engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code="nvd",
            page=malformed,
        )

    assert error.value.error_code == "INVALID_COLLECTOR_PAGE"
    assert _snapshot(inventory_engine, acquired.source_run_id)[2:] == (0, 0)


def test_storage_validation_failure_mid_page_rolls_back_everything(
    inventory_engine, monkeypatch
):
    from security_agent.sync import engine as sync_engine

    acquired = _start(inventory_engine)
    before = _snapshot(inventory_engine, acquired.source_run_id)
    original_save = sync_engine.save_record_revision
    calls = 0

    def fail_second(connection, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise SourceRecordValidationError("injected invalid record")
        return original_save(connection, **kwargs)

    monkeypatch.setattr(sync_engine, "save_record_revision", fail_second)
    with pytest.raises(SyncExecutionError) as error:
        _persist_page(
            inventory_engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code="nvd",
            page=_page(_record("first", {}), _record("second", {}), cursor="new", more=True),
        )

    assert error.value.error_code == "SOURCE_RECORD_INVALID"
    assert calls == 2
    assert _snapshot(inventory_engine, acquired.source_run_id) == before


def test_sql_constraint_failure_rolls_back_entire_page(inventory_engine):
    acquired = _start(inventory_engine)
    before = _snapshot(inventory_engine, acquired.source_run_id)
    with inventory_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER reject_test_revision BEFORE INSERT ON source_record_revision "
            "WHEN NEW.payload_json = '{\"fail\":true}' BEGIN "
            "SELECT RAISE(ABORT, 'injected constraint failure'); END"
        )

    with pytest.raises(SyncExecutionError) as error:
        _persist_page(
            inventory_engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code="nvd",
            page=_page(
                _record("first", {"ok": True}),
                _record("second", {"fail": True}),
                cursor="new",
                more=True,
            ),
        )

    assert error.value.error_code == "DATABASE_ERROR"
    assert _snapshot(inventory_engine, acquired.source_run_id) == before


def test_failed_next_page_preserves_previous_committed_page(inventory_engine):
    acquired = _start(inventory_engine)
    first = _persist_page(
        inventory_engine,
        source_id=acquired.source_id,
        source_run_id=acquired.source_run_id,
        source_code="nvd",
        page=_page(_record("saved", {"v": 1}), cursor="checkpoint", more=True),
    )
    committed = _snapshot(inventory_engine, acquired.source_run_id)

    with pytest.raises(SyncExecutionError):
        _persist_page(
            inventory_engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code="nvd",
            page=_page(_record("bad", {"bad": float("nan")}), cursor="later", more=True),
        )

    assert first.records_created == 1
    assert _snapshot(inventory_engine, acquired.source_run_id) == committed
    assert committed[1][1] == "checkpoint"


def test_stale_owner_after_takeover_cannot_persist_page(inventory_engine):
    old = _start(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET lease_expires_at = :expired "
                "WHERE source_id = :source_id"
            ),
            {
                "expired": "2000-01-01T00:00:00.000000Z",
                "source_id": old.source_id,
            },
        )
    new = _start_source_run(inventory_engine, "nvd", max_pages=10)

    with pytest.raises(SyncLeaseLostError):
        _persist_page(
            inventory_engine,
            source_id=old.source_id,
            source_run_id=old.source_run_id,
            source_code="nvd",
            page=_page(_record("stale", {})),
        )

    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceSyncState.active_run_id).where(
                SourceSyncState.source_id == old.source_id
            )
        ).scalar_one() == new.source_run_id
    assert _snapshot(inventory_engine, old.source_run_id)[2:] == (0, 0)


def test_expired_lease_cannot_persist_without_takeover(inventory_engine):
    acquired = _start(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET lease_expires_at = :expired "
                "WHERE source_id = :source_id"
            ),
            {"expired": "2000-01-01T00:00:00.000000Z", "source_id": acquired.source_id},
        )
    before = _snapshot(inventory_engine, acquired.source_run_id)

    with pytest.raises(SyncLeaseLostError):
        _persist_page(
            inventory_engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code="nvd",
            page=_page(_record("expired", {})),
        )

    assert _snapshot(inventory_engine, acquired.source_run_id) == before


def test_non_running_sync_state_is_rejected_without_writes(inventory_engine):
    acquired = _start(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source_sync_state SET status = 'failed' WHERE source_id = :id"),
            {"id": acquired.source_id},
        )
    before = _snapshot(inventory_engine, acquired.source_run_id)

    with pytest.raises(SyncStateConsistencyError):
        _persist_page(
            inventory_engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code="nvd",
            page=_page(_record("inconsistent", {})),
        )

    assert _snapshot(inventory_engine, acquired.source_run_id) == before


def test_enabled_source_renews_lease(inventory_engine):
    acquired = _start(inventory_engine)
    old_expiry = acquired.lease_expires_at

    result = _persist_page(
        inventory_engine,
        source_id=acquired.source_id,
        source_run_id=acquired.source_run_id,
        source_code="nvd",
        page=_page(),
    )

    state = _snapshot(inventory_engine, acquired.source_run_id)[1]
    assert result.source_enabled is True and result.run_finished is False
    assert state[0] == "running"
    assert state[2] == acquired.source_run_id
    assert state[3] > old_expiry


def test_disabled_source_persists_page_and_finishes_without_failure_increment(
    inventory_engine,
):
    acquired = _start(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET consecutive_failures = 4, "
                "last_success_at = 'prior-success' WHERE source_id = :source_id"
            ),
            {"source_id": acquired.source_id},
        )
    source_store.set_source_enabled(inventory_engine, "nvd", False)

    result = _persist_page(
        inventory_engine,
        source_id=acquired.source_id,
        source_run_id=acquired.source_run_id,
        source_code="nvd",
        page=_page(_record("disabled-page", {"saved": True}), cursor="after", more=True),
    )

    run, state, records, revisions = _snapshot(inventory_engine, acquired.source_run_id)
    assert result.source_enabled is False and result.run_finished is True
    assert (result.records_received, result.records_processed, result.records_created) == (1, 1, 1)
    assert run[0] == "failed" and run[1] is not None and run[6] == "SOURCE_DISABLED"
    assert datetime.fromisoformat(run[1].replace("Z", "+00:00")).utcoffset() == timedelta(0)
    assert state[0] == "failed"
    assert state[1] == "after"
    assert state[2] is None and state[3] is None
    assert state[4] == 4 and state[5] == "prior-success"
    assert state[6] == "SOURCE_DISABLED"
    assert records == revisions == 1
