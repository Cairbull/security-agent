"""Operator recovery lifecycle tests for scheduled Ubuntu OVAL sessions.

Covers the approved recovery design: read-only inspection (state findings are
reported, never repaired), confirmed retry (state-only; the next normal sync
retries the exact same page through the regular Scheduler/Engine path) and
confirmed abandon (terminal operator exit with durable audit). Every mutating
action commits its state change together with one sync_recovery_audit event in
a single transaction, refuses unexpired leases, finalizes expired orphaned
runs exactly like the engine's lease-expiry handling, and preserves sessions,
cursors, committed records and historical runs. All tests use temporary
migrated SQLite databases, fake collectors and fake clocks; no real network,
VPS or production data is touched.
"""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text, update

from security_agent.collectors.contracts import CollectorPage, RawSourceRecord
from security_agent.collectors.errors import CollectorParsingError
from security_agent.collectors.fake import FakeCollector, FakeFailure
from security_agent.sources.models import SourceRun, SourceSyncState
from security_agent.sources.store import SourceNotFoundError
from security_agent.sync import recovery as recovery_module
from security_agent.sync.clock import FakeClock
from security_agent.sync.engine import run_source_sync
from security_agent.sync.errors import SyncExecutionError
from security_agent.sync.page_errors import cursor_fingerprint
from security_agent.sync.policy import SyncPolicy
from security_agent.sync.scheduler import SyncScheduler
from security_agent.sync.scheduler_models import ScheduleAction
from security_agent.sync.scheduler_repository import SqliteSchedulerRepository
from security_agent.sync.session_state import deserialize_active_sync_session
from security_agent.sync.sleeper import FakeSleeper


NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)
NOW_TEXT = "2026-01-10T00:00:00.000000Z"
DUE_TEXT = "2026-01-10T00:15:00.000000Z"
SOURCE_CODE = "ubuntu_oval_cve_resolute"
REASON = "verified upstream feed fix"

# The second failure starts at NOW+15min; orphan scenarios attach a run that
# started after every existing run (runs carry real-clock started_at values)
# and a lease the fake clock can evaluate deterministically.
ORPHAN_EXPIRED_LEASE = "2026-01-10T00:15:59.000000Z"
ORPHAN_UNEXPIRED_LEASE = "2026-01-10T00:21:00.000000Z"
ORPHAN_CLOCK_TEXT = "2026-01-10T00:16:00.000000Z"


# -- helpers ---------------------------------------------------------------------


def _enable_source(engine, code=SOURCE_CODE):
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE source SET enabled = 1 WHERE code = :code"),
            {"code": code},
        )
        return connection.execute(
            text("SELECT id FROM source WHERE code = :code"), {"code": code}
        ).scalar_one()


def _source_id(engine, code=SOURCE_CODE):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT id FROM source WHERE code = :code"), {"code": code}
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
    return FakeCollector(code, {None: FakeFailure(CollectorParsingError, "malformed feed")})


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
                "active_run_id, last_error_code, consecutive_failures, "
                "lease_expires_at, last_success_at, last_attempt_at "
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


def _latest_run_id(engine, code=SOURCE_CODE):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT id FROM source_run WHERE source_id = :source_id "
                "ORDER BY started_at DESC, id DESC LIMIT 1"
            ),
            {"source_id": _source_id(engine, code)},
        ).scalar_one()


def _run_row(engine, run_id):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT status, error_code, finished_at FROM source_run "
                "WHERE id = :id"
            ),
            {"id": run_id},
        ).mappings().one()


def _audit_rows(engine):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT id, source_id, action, session_id, phase, window_index, "
                "cursor_fingerprint, failure_count, run_id, operator_reason, "
                "created_at FROM sync_recovery_audit ORDER BY id"
            )
        ).all()


def _state_snapshot(engine):
    with engine.connect() as connection:
        return {
            "source": connection.execute(
                text("SELECT * FROM source ORDER BY id")
            ).all(),
            "source_sync_state": connection.execute(
                text("SELECT * FROM source_sync_state ORDER BY source_id")
            ).all(),
            "sync_page_errors": connection.execute(
                text("SELECT * FROM sync_page_errors ORDER BY id")
            ).all(),
            "source_run": connection.execute(
                text("SELECT * FROM source_run ORDER BY id")
            ).all(),
            "sync_recovery_audit": connection.execute(
                text("SELECT * FROM sync_recovery_audit ORDER BY id")
            ).all(),
            "source_record": connection.execute(
                text("SELECT * FROM source_record ORDER BY id")
            ).all(),
            "source_record_revision": connection.execute(
                text("SELECT * FROM source_record_revision ORDER BY id")
            ).all(),
        }


def _now_text(clock):
    return (
        clock.now()
        .astimezone(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _seed_two_failures(engine):
    """Drive the scheduled lifecycle to needs_review=1 with two failures."""
    _enable_source(engine)
    clock = FakeClock(NOW)
    with pytest.raises(SyncExecutionError):
        _run(engine, _parsing_failure_collector(), _decision(engine), clock=clock)
    clock.advance_wall(15 * 60)
    retry_decision = _decision(engine, now=clock.now())
    assert retry_decision.action is ScheduleAction.RETRY_PAGE
    with pytest.raises(SyncExecutionError):
        _run(engine, _parsing_failure_collector(), retry_decision, clock=clock)
    assert _sync_state_row(engine)[1] == 1
    return clock


def _shift_utc_timestamp(value, *, minutes):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    shifted = parsed + timedelta(minutes=minutes)
    return shifted.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _attach_orphan_run(engine, *, lease_expires_at):
    """Attach a running orphaned run with the given lease expiry.

    The orphan starts one minute after every existing run so it is unambiguously
    the latest SourceRun regardless of the real-clock run timestamps.
    """
    source_id = _source_id(engine)
    with engine.begin() as connection:
        latest_started_at = connection.execute(
            text(
                "SELECT MAX(started_at) FROM source_run "
                "WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        ).scalar_one()
        run_id = connection.execute(
            SourceRun.__table__.insert()
            .values(
                source_id=source_id,
                started_at=_shift_utc_timestamp(latest_started_at, minutes=1),
                status="running",
                records_received=0,
                records_processed=0,
                records_created=0,
                records_updated=0,
            )
            .returning(SourceRun.__table__.c.id)
        ).scalar_one()
        connection.execute(
            update(SourceSyncState.__table__)
            .where(SourceSyncState.__table__.c.source_id == source_id)
            .values(active_run_id=run_id, lease_expires_at=lease_expires_at)
        )
    return run_id


def _seed_committed_page_failure(engine):
    """Commit one page, then fail the next page twice → needs_review."""
    _enable_source(engine)
    clock = FakeClock(NOW)
    record = RawSourceRecord(
        external_record_id="USN-7000-1",
        payload={"notes": "test record for the recovery lifecycle"},
    )
    first_collector = FakeCollector(
        SOURCE_CODE,
        {
            None: CollectorPage((record,), "cursor-2", True),
            "cursor-2": FakeFailure(CollectorParsingError, "malformed second page"),
        },
    )
    with pytest.raises(SyncExecutionError):
        _run(engine, first_collector, _decision(engine), clock=clock)
    clock.advance_wall(15 * 60)
    retry_decision = _decision(engine, now=clock.now())
    assert retry_decision.action is ScheduleAction.RETRY_PAGE
    second_collector = FakeCollector(
        SOURCE_CODE,
        {"cursor-2": FakeFailure(CollectorParsingError, "malformed second page")},
    )
    with pytest.raises(SyncExecutionError):
        _run(engine, second_collector, retry_decision, clock=clock)
    assert _sync_state_row(engine)[1] == 1
    assert _sync_state_row(engine)[2] == "cursor-2"
    return clock


# -- read-only inspection ---------------------------------------------------------


def test_inspection_reports_recovery_state_without_mutating_anything(
    inventory_engine,
):
    clock = _seed_two_failures(inventory_engine)
    page_error = _page_error_row(inventory_engine)
    saved_session = deserialize_active_sync_session(_sync_state_row(inventory_engine)[3])
    snapshot_before = _state_snapshot(inventory_engine)

    inspection = recovery_module.inspect_recovery(
        inventory_engine, SOURCE_CODE, clock, policy=SyncPolicy()
    )

    assert inspection.source_code == SOURCE_CODE
    assert inspection.source_enabled is True
    assert inspection.sync_status == "failed"
    assert inspection.needs_review is True
    assert inspection.last_error_code == "COLLECTOR_PARSING_ERROR"
    assert inspection.consecutive_failures == 2
    assert inspection.session is not None
    assert inspection.session.session_id == page_error[2]
    assert inspection.session.session_id == saved_session.session_id
    assert inspection.session.mode == "full_snapshot"
    assert inspection.session.phase == "full_snapshot"
    assert inspection.session.window_index == 0
    # The cursor is not set (the first page never completed): no fingerprint is
    # displayed, matching the "Cursor: not set" convention of sources status.
    assert inspection.cursor_set is False
    assert inspection.cursor_fingerprint is None
    assert inspection.page_error is not None
    assert inspection.page_error.page_error_key == page_error[1]
    assert inspection.page_error.failure_count == 2
    assert inspection.page_error.next_retry_at == DUE_TEXT
    assert inspection.page_error.retry_due is True
    assert inspection.page_error.last_error_code == "COLLECTOR_PARSING_ERROR"
    assert inspection.active_run is None
    assert inspection.latest_run_id is not None
    assert inspection.next_action == "NEEDS_REVIEW"
    assert inspection.next_action_reason == "operator_review_required"
    assert inspection.recent_audit_events == ()
    assert inspection.findings == ()

    # Inspection is strictly read-only.
    assert _state_snapshot(inventory_engine) == snapshot_before


def test_inspection_previews_not_due_during_the_cooldown(inventory_engine):
    _enable_source(inventory_engine)
    with pytest.raises(SyncExecutionError):
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            _decision(inventory_engine),
            clock=FakeClock(NOW),
        )

    inspection = recovery_module.inspect_recovery(
        inventory_engine,
        SOURCE_CODE,
        FakeClock(NOW),
        policy=SyncPolicy(),
    )
    assert inspection.needs_review is False
    assert inspection.page_error is not None
    assert inspection.page_error.retry_due is False
    assert inspection.next_action == "NOT_DUE"
    assert inspection.next_action_reason == "waiting_for_page_retry"
    assert inspection.findings == ()


def test_inspection_without_policy_skips_the_preview(inventory_engine):
    _seed_two_failures(inventory_engine)
    inspection = recovery_module.inspect_recovery(
        inventory_engine, SOURCE_CODE, FakeClock(NOW + timedelta(minutes=15))
    )
    assert inspection.next_action is None
    assert inspection.next_action_reason is None


def test_inspection_unknown_source_raises(inventory_engine):
    with pytest.raises(SourceNotFoundError):
        recovery_module.inspect_recovery(inventory_engine, "no_such_source", FakeClock(NOW))


def test_inspection_reports_invalid_session_json_without_repairing(inventory_engine):
    _seed_two_failures(inventory_engine)
    source_id = _source_id(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state "
                "SET active_sync_session = '{\"broken\": true}' "
                "WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        )
    snapshot = _state_snapshot(inventory_engine)

    inspection = recovery_module.inspect_recovery(
        inventory_engine, SOURCE_CODE, FakeClock(NOW + timedelta(minutes=15))
    )
    assert "active_session_invalid" in inspection.findings
    assert "page_error_without_session" in inspection.findings
    assert inspection.session is None
    # The corrupt state is reported, never repaired.
    assert _state_snapshot(inventory_engine) == snapshot


def test_inspection_reports_cursor_without_session(inventory_engine):
    _seed_two_failures(inventory_engine)
    source_id = _source_id(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET active_sync_session = NULL, "
                "cursor = 'orphan-cursor' WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        )
    snapshot = _state_snapshot(inventory_engine)

    inspection = recovery_module.inspect_recovery(
        inventory_engine, SOURCE_CODE, FakeClock(NOW + timedelta(minutes=15))
    )
    assert "cursor_without_session" in inspection.findings
    assert "page_error_without_session" in inspection.findings
    assert inspection.cursor_set is True
    assert inspection.cursor_fingerprint == cursor_fingerprint("orphan-cursor")
    assert _state_snapshot(inventory_engine) == snapshot


def test_inspection_reports_page_error_identity_mismatches(inventory_engine):
    _seed_two_failures(inventory_engine)
    clock = FakeClock(NOW + timedelta(minutes=15))
    original_session_id = _page_error_row(inventory_engine)[2]

    # A page error pointing at a different session.
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE sync_page_errors SET session_id = 'other-session'")
        )
    inspection = recovery_module.inspect_recovery(inventory_engine, SOURCE_CODE, clock)
    assert "page_error_session_mismatch" in inspection.findings

    # The session identity matches again but the stored key does not.
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE sync_page_errors SET session_id = :session_id, "
                "page_error_key = :key"
            ),
            {"session_id": original_session_id, "key": "b" * 64},
        )
    inspection = recovery_module.inspect_recovery(inventory_engine, SOURCE_CODE, clock)
    assert "page_error_key_mismatch" in inspection.findings
    assert "page_error_session_mismatch" not in inspection.findings


def test_inspection_reports_lease_and_run_inconsistencies(inventory_engine):
    _seed_two_failures(inventory_engine)
    clock = FakeClock(NOW + timedelta(minutes=15))
    source_id = _source_id(inventory_engine)
    latest_run_id = _latest_run_id(inventory_engine)

    # The owner pair is DB-constrained, so corrupt the referenced run instead:
    # it points at a finalized run with an otherwise valid lease.
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET active_run_id = :run_id, "
                "lease_expires_at = :lease WHERE source_id = :source_id"
            ),
            {
                "run_id": latest_run_id,
                "lease": ORPHAN_UNEXPIRED_LEASE,
                "source_id": source_id,
            },
        )
    inspection = recovery_module.inspect_recovery(inventory_engine, SOURCE_CODE, clock)
    assert "active_run_not_running" in inspection.findings
    assert inspection.active_run is not None
    assert inspection.active_run.lease_expired is False

    # An unparseable lease expiry is reported without crashing.
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET lease_expires_at = 'not-a-timestamp' "
                "WHERE source_id = :source_id"
            ),
            {"source_id": source_id},
        )
    inspection = recovery_module.inspect_recovery(inventory_engine, SOURCE_CODE, clock)
    assert "lease_expiry_invalid" in inspection.findings
    assert inspection.active_run is not None
    assert inspection.active_run.lease_expired is None

    # NOTE: an owner pointing at a missing/foreign run (active_run_missing) and
    # a half-set owner pair (lease_pair_inconsistent) are both blocked by the
    # database's composite FK / CHECK constraints, so they are defensive-only
    # findings that cannot be constructed through SQL here.


def test_inspection_reports_needs_review_without_page_error(inventory_engine):
    _seed_two_failures(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(text("DELETE FROM sync_page_errors"))
    snapshot = _state_snapshot(inventory_engine)

    inspection = recovery_module.inspect_recovery(
        inventory_engine, SOURCE_CODE, FakeClock(NOW + timedelta(minutes=15))
    )
    assert "needs_review_without_page_error" in inspection.findings
    assert inspection.page_error is None
    assert _state_snapshot(inventory_engine) == snapshot


# -- confirmed retry ---------------------------------------------------------------


def test_retry_clears_needs_review_and_preserves_everything_else(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    state_before = _sync_state_row(inventory_engine)
    page_error_before = _page_error_row(inventory_engine)
    runs_before = _state_snapshot(inventory_engine)["source_run"]
    latest_run_id = _latest_run_id(inventory_engine)

    result = recovery_module.retry_page(
        inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
    )

    assert result.action == "retry"
    assert result.session_id == page_error_before[2]
    assert result.phase == "full_snapshot"
    assert result.window_index == 0
    assert result.cursor_fingerprint == cursor_fingerprint(None)
    assert result.failure_count == 2
    assert result.run_id == latest_run_id
    assert result.operator_reason == REASON
    assert result.created_at == DUE_TEXT
    assert result.orphan_run_finalized is False

    # Only needs_review (and the bookkeeping timestamp) changed.
    (
        status,
        needs_review,
        cursor,
        session_payload,
        active_run_id,
        last_error_code,
        failures,
        lease_expires_at,
        last_success_at,
        _,
    ) = _sync_state_row(inventory_engine)
    assert needs_review == 0
    assert status == state_before[0]
    assert cursor == state_before[2]
    assert session_payload == state_before[3]
    assert active_run_id == state_before[4]
    assert last_error_code == state_before[5]
    assert failures == state_before[6]
    assert lease_expires_at == state_before[7]
    assert last_success_at == state_before[8]

    # The page-error row, historical runs and committed data are untouched.
    assert _page_error_row(inventory_engine) == page_error_before
    assert _state_snapshot(inventory_engine)["source_run"] == runs_before
    assert _state_snapshot(inventory_engine)["source_record"] == []

    # One audit event committed atomically with the mutation.
    audit_rows = _audit_rows(inventory_engine)
    assert len(audit_rows) == 1
    (
        audit_id,
        audit_source_id,
        audit_action,
        audit_session,
        audit_phase,
        audit_window,
        audit_fingerprint,
        audit_failures,
        audit_run_id,
        audit_reason,
        audit_created,
    ) = audit_rows[0]
    assert audit_action == "retry"
    assert audit_session == page_error_before[2]
    assert audit_phase == "full_snapshot"
    assert audit_window == 0
    assert audit_fingerprint == cursor_fingerprint(None)
    assert audit_failures == 2
    assert audit_run_id == latest_run_id
    assert audit_reason == REASON
    assert audit_created == DUE_TEXT
    assert audit_id == result.audit_event_id

    # The next normal sync retries the exact same page.
    decision = _decision(inventory_engine, now=clock.now())
    assert decision.action is ScheduleAction.RETRY_PAGE
    assert decision.page_error_key == page_error_before[1]
    assert decision.session_id == page_error_before[2]


def test_retry_then_normal_sync_retries_the_exact_page(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    recovery_module.retry_page(
        inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
    )

    clock.advance_wall(60)
    decision = _decision(inventory_engine, now=clock.now())
    assert decision.action is ScheduleAction.RETRY_PAGE

    collector = FakeCollector(SOURCE_CODE, {None: CollectorPage((), None, False)})
    result = _run(inventory_engine, collector, decision, clock=clock)

    assert result.status == "succeeded"
    # The retry fetched the exact failed page: the same null cursor, once.
    assert len(collector.calls) == 1
    assert collector.calls[0][0] is None
    # The successful retry deleted only the matching page-error row.
    assert _page_error_row(inventory_engine) is None
    status, needs_review, cursor, session_payload, *_ = _sync_state_row(inventory_engine)
    assert status == "succeeded"
    assert needs_review == 0
    assert cursor is None
    assert session_payload is None
    assert [tuple(item) for item in _run_history(inventory_engine)] == [
        ("failed", "COLLECTOR_PARSING_ERROR"),
        ("failed", "COLLECTOR_PARSING_ERROR"),
        ("succeeded", None),
    ]
    # The audit history preserved the retry event.
    assert len(_audit_rows(inventory_engine)) == 1


def test_retry_preserves_committed_records_and_lets_the_sync_finish(inventory_engine):
    clock = _seed_committed_page_failure(inventory_engine)
    records_before = _state_snapshot(inventory_engine)["source_record"]
    revisions_before = _state_snapshot(inventory_engine)["source_record_revision"]
    runs_before = _state_snapshot(inventory_engine)["source_run"]
    page_error_before = _page_error_row(inventory_engine)

    recovery_module.retry_page(
        inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
    )

    # Committed records and historical runs survived the recovery action.
    snapshot_after = _state_snapshot(inventory_engine)
    assert snapshot_after["source_record"] == records_before
    assert snapshot_after["source_record_revision"] == revisions_before
    assert snapshot_after["source_run"] == runs_before
    assert _page_error_row(inventory_engine) == page_error_before
    assert len(records_before) == 1
    assert len(revisions_before) == 1

    # The cursor is still parked at the failed page; only its fingerprint is
    # ever exposed.
    state = _sync_state_row(inventory_engine)
    assert state[2] == "cursor-2"
    inspection = recovery_module.inspect_recovery(inventory_engine, SOURCE_CODE, clock)
    assert inspection.cursor_fingerprint == cursor_fingerprint("cursor-2")

    # The next normal sync retries the exact same page and finishes.
    clock.advance_wall(60)
    decision = _decision(inventory_engine, now=clock.now())
    assert decision.action is ScheduleAction.RETRY_PAGE
    assert decision.page_error_key == page_error_before[1]
    final_collector = FakeCollector(SOURCE_CODE, {"cursor-2": CollectorPage((), None, False)})
    result = _run(inventory_engine, final_collector, decision, clock=clock)

    assert result.status == "succeeded"
    assert len(final_collector.calls) == 1
    assert final_collector.calls[0][0] == "cursor-2"
    assert final_collector.calls[0][0] == state[2]

    # The committed record survived the whole recovery cycle and the run
    # history is complete and append-only.
    final_snapshot = _state_snapshot(inventory_engine)
    assert len(final_snapshot["source_record"]) == 1
    assert len(final_snapshot["source_record_revision"]) == 1
    assert [tuple(item) for item in _run_history(inventory_engine)] == [
        ("failed", "COLLECTOR_PARSING_ERROR"),
        ("failed", "COLLECTOR_PARSING_ERROR"),
        ("succeeded", None),
    ]
    assert _page_error_row(inventory_engine) is None
    status, needs_review, cursor, session_payload, *_ = _sync_state_row(inventory_engine)
    assert status == "succeeded"
    assert needs_review == 0
    assert cursor is None
    assert session_payload is None


def test_retry_refused_when_source_disabled(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source SET enabled = 0 WHERE code = :code"),
            {"code": SOURCE_CODE},
        )
    snapshot = _state_snapshot(inventory_engine)

    with pytest.raises(recovery_module.RecoveryRefused) as exc_info:
        recovery_module.retry_page(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
        )
    assert exc_info.value.reason_code == "source_disabled"
    assert _state_snapshot(inventory_engine) == snapshot


def test_retry_refused_when_needs_review_not_set(inventory_engine):
    _enable_source(inventory_engine)
    with pytest.raises(SyncExecutionError):
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            _decision(inventory_engine),
            clock=FakeClock(NOW),
        )
    # One failure only: still inside the automatic cooldown cycle.
    snapshot = _state_snapshot(inventory_engine)
    with pytest.raises(recovery_module.RecoveryRefused) as exc_info:
        recovery_module.retry_page(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=FakeClock(NOW)
        )
    assert exc_info.value.reason_code == "needs_review_not_set"
    assert _state_snapshot(inventory_engine) == snapshot


def test_retry_refused_with_unexpired_lease(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    clock.advance_wall(60)
    _attach_orphan_run(inventory_engine, lease_expires_at=ORPHAN_UNEXPIRED_LEASE)
    snapshot = _state_snapshot(inventory_engine)

    with pytest.raises(recovery_module.RecoveryRefused) as exc_info:
        recovery_module.retry_page(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
        )
    assert exc_info.value.reason_code == "lease_not_expired"
    assert _state_snapshot(inventory_engine) == snapshot


def test_retry_after_lease_expiry_is_accepted_and_the_next_sync_finalizes_the_orphan(
    inventory_engine,
):
    clock = _seed_two_failures(inventory_engine)
    clock.advance_wall(60)
    orphan_run_id = _attach_orphan_run(
        inventory_engine, lease_expires_at=ORPHAN_EXPIRED_LEASE
    )

    result = recovery_module.retry_page(
        inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
    )
    # Retry is state-only: it leaves the orphaned run to the engine.
    assert result.orphan_run_finalized is False
    assert result.run_id == orphan_run_id
    assert _run_row(inventory_engine, orphan_run_id)["status"] == "running"

    clock.advance_wall(60)
    decision = _decision(inventory_engine, now=clock.now())
    assert decision.action is ScheduleAction.RETRY_PAGE
    collector = FakeCollector(SOURCE_CODE, {None: CollectorPage((), None, False)})
    result = _run(inventory_engine, collector, decision, clock=clock)

    assert result.status == "succeeded"
    # The engine's lease-expiry handling closed the orphan exactly once.
    orphan = _run_row(inventory_engine, orphan_run_id)
    assert orphan["status"] == "failed"
    assert orphan["error_code"] == "RUN_INTERRUPTED"
    assert orphan["finished_at"] is not None
    status, needs_review, cursor, session_payload, *_ = _sync_state_row(inventory_engine)
    assert status == "succeeded"
    assert needs_review == 0
    assert _page_error_row(inventory_engine) is None
    assert [tuple(item) for item in _run_history(inventory_engine)] == [
        ("failed", "COLLECTOR_PARSING_ERROR"),
        ("failed", "COLLECTOR_PARSING_ERROR"),
        ("failed", "RUN_INTERRUPTED"),
        ("succeeded", None),
    ]


def test_retry_refused_without_matching_page_error(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(text("DELETE FROM sync_page_errors"))
    snapshot = _state_snapshot(inventory_engine)

    with pytest.raises(recovery_module.RecoveryRefused) as exc_info:
        recovery_module.retry_page(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
        )
    assert exc_info.value.reason_code == "page_error_missing"
    assert _state_snapshot(inventory_engine) == snapshot


def test_retry_refused_on_page_error_fingerprint_mismatch(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE sync_page_errors SET page_error_key = '{}'".format("b" * 64))
        )
    snapshot = _state_snapshot(inventory_engine)

    with pytest.raises(recovery_module.RecoveryRefused) as exc_info:
        recovery_module.retry_page(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
        )
    assert exc_info.value.reason_code == "page_error_key_mismatch"
    assert _state_snapshot(inventory_engine) == snapshot


def test_retry_refused_on_page_error_session_mismatch(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(text("UPDATE sync_page_errors SET phase = 'incremental'"))
    snapshot = _state_snapshot(inventory_engine)

    with pytest.raises(recovery_module.RecoveryRefused) as exc_info:
        recovery_module.retry_page(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
        )
    assert exc_info.value.reason_code == "page_error_session_mismatch"
    assert _state_snapshot(inventory_engine) == snapshot


def test_retry_rejected_for_other_sources(inventory_engine):
    for code in ("nvd", "cisa_kev", "nginx_security"):
        with pytest.raises(recovery_module.RecoveryUnsupportedSourceError):
            recovery_module.retry_page(
                inventory_engine, code, operator_reason=REASON, clock=FakeClock(NOW)
            )


def test_second_retry_without_a_new_failure_is_refused(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    recovery_module.retry_page(
        inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
    )
    with pytest.raises(recovery_module.RecoveryRefused) as exc_info:
        recovery_module.retry_page(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
        )
    assert exc_info.value.reason_code == "needs_review_not_set"
    assert len(_audit_rows(inventory_engine)) == 1


def test_operator_reason_validation():
    assert recovery_module.validate_operator_reason("  checked upstream  ") == (
        "checked upstream"
    )
    assert recovery_module.validate_operator_reason("a" * 512) == "a" * 512
    for invalid in ("", "   ", "line\nbreak", "tab\tseparated", "\x7f", "a" * 513, None, 5):
        with pytest.raises(ValueError):
            recovery_module.validate_operator_reason(invalid)


def test_retry_refused_with_invalid_reason_without_mutation(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    snapshot = _state_snapshot(inventory_engine)
    with pytest.raises(ValueError):
        recovery_module.retry_page(
            inventory_engine, SOURCE_CODE, operator_reason="  ", clock=clock
        )
    assert _state_snapshot(inventory_engine) == snapshot


# -- confirmed abandon -------------------------------------------------------------


def test_abandon_clears_session_state_and_preserves_history(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    page_error_before = _page_error_row(inventory_engine)
    state_before = _sync_state_row(inventory_engine)
    runs_before = _state_snapshot(inventory_engine)["source_run"]
    latest_run_id = _latest_run_id(inventory_engine)

    result = recovery_module.abandon_session(
        inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
    )

    assert result.action == "abandon"
    assert result.session_id == page_error_before[2]
    assert result.failure_count == 2
    assert result.run_id == latest_run_id
    assert result.operator_reason == REASON
    assert result.created_at == DUE_TEXT
    assert result.orphan_run_finalized is False

    (
        status,
        needs_review,
        cursor,
        session_payload,
        active_run_id,
        last_error_code,
        failures,
        lease_expires_at,
        last_success_at,
        _,
    ) = _sync_state_row(inventory_engine)
    assert needs_review == 0
    # An incomplete snapshot is never marked successful.
    assert status == "failed"
    assert last_success_at == state_before[8]
    assert cursor is None
    assert session_payload is None
    assert active_run_id is None
    assert lease_expires_at is None
    # Failure counters and the last error are preserved (no orphan was run).
    assert last_error_code == state_before[5]
    assert failures == state_before[6]

    # Only the session, cursor, needs_review and the matching page error were
    # cleared; historical runs and committed data are untouched.
    assert _page_error_row(inventory_engine) is None
    assert _state_snapshot(inventory_engine)["source_run"] == runs_before
    assert _state_snapshot(inventory_engine)["source_record"] == []

    # The source was not enabled/disabled by the action and no new sync was
    # started: the next scheduled decision would start a fresh lifecycle.
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT enabled FROM source WHERE code = :code"),
            {"code": SOURCE_CODE},
        ).scalar_one() == 1
    decision = _decision(inventory_engine, now=clock.now())
    assert decision.action is ScheduleAction.START_INITIAL
    assert len(_state_snapshot(inventory_engine)["source_run"]) == len(runs_before)

    # One audit event committed atomically with the mutation.
    audit_rows = _audit_rows(inventory_engine)
    assert len(audit_rows) == 1
    (
        audit_id,
        audit_source_id,
        audit_action,
        audit_session,
        audit_phase,
        audit_window,
        audit_fingerprint,
        audit_failures,
        audit_run_id,
        audit_reason,
        audit_created,
    ) = audit_rows[0]
    assert audit_action == "abandon"
    assert audit_session == page_error_before[2]
    assert audit_phase == "full_snapshot"
    assert audit_window == 0
    assert audit_fingerprint == cursor_fingerprint(None)
    assert audit_failures == 2
    assert audit_run_id == latest_run_id
    assert audit_reason == REASON
    assert audit_created == DUE_TEXT
    assert audit_id == result.audit_event_id


def test_abandon_refused_with_unexpired_lease(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    clock.advance_wall(60)
    _attach_orphan_run(inventory_engine, lease_expires_at=ORPHAN_UNEXPIRED_LEASE)
    snapshot = _state_snapshot(inventory_engine)

    with pytest.raises(recovery_module.RecoveryRefused) as exc_info:
        recovery_module.abandon_session(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
        )
    assert exc_info.value.reason_code == "lease_not_expired"
    assert _state_snapshot(inventory_engine) == snapshot


def test_abandon_finalizes_an_expired_orphan_run(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    clock.advance_wall(60)
    orphan_run_id = _attach_orphan_run(
        inventory_engine, lease_expires_at=ORPHAN_EXPIRED_LEASE
    )
    failures_before = _sync_state_row(inventory_engine)[6]

    result = recovery_module.abandon_session(
        inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
    )
    assert result.orphan_run_finalized is True
    assert result.run_id == orphan_run_id

    # The orphan was finalized exactly like the engine's lease-expiry handling.
    orphan = _run_row(inventory_engine, orphan_run_id)
    assert orphan["status"] == "failed"
    assert orphan["error_code"] == "RUN_INTERRUPTED"
    assert orphan["finished_at"] == ORPHAN_CLOCK_TEXT

    (
        status,
        needs_review,
        cursor,
        session_payload,
        active_run_id,
        last_error_code,
        failures,
        lease_expires_at,
        last_success_at,
        _,
    ) = _sync_state_row(inventory_engine)
    assert needs_review == 0
    assert status == "failed"
    assert cursor is None
    assert session_payload is None
    assert active_run_id is None
    assert lease_expires_at is None
    assert last_error_code == "RUN_INTERRUPTED"
    assert failures == failures_before + 1
    assert last_success_at is None

    audit_rows = _audit_rows(inventory_engine)
    assert len(audit_rows) == 1
    assert audit_rows[0][8] == orphan_run_id
    # The abandon started no new run.
    assert len(_run_history(inventory_engine)) == 3


def test_abandon_does_not_require_an_enabled_source(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(
            text("UPDATE source SET enabled = 0 WHERE code = :code"),
            {"code": SOURCE_CODE},
        )

    result = recovery_module.abandon_session(
        inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
    )
    assert result.action == "abandon"
    with inventory_engine.connect() as connection:
        assert connection.execute(
            text("SELECT enabled FROM source WHERE code = :code"),
            {"code": SOURCE_CODE},
        ).scalar_one() == 0


def test_abandon_refused_when_needs_review_not_set(inventory_engine):
    _enable_source(inventory_engine)
    with pytest.raises(SyncExecutionError):
        _run(
            inventory_engine,
            _parsing_failure_collector(),
            _decision(inventory_engine),
            clock=FakeClock(NOW),
        )
    with pytest.raises(recovery_module.RecoveryRefused) as exc_info:
        recovery_module.abandon_session(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=FakeClock(NOW)
        )
    assert exc_info.value.reason_code == "needs_review_not_set"


def test_abandon_refused_without_matching_page_error(inventory_engine):
    clock = _seed_two_failures(inventory_engine)
    with inventory_engine.begin() as connection:
        connection.execute(text("DELETE FROM sync_page_errors"))
    snapshot = _state_snapshot(inventory_engine)

    with pytest.raises(recovery_module.RecoveryRefused) as exc_info:
        recovery_module.abandon_session(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
        )
    assert exc_info.value.reason_code == "page_error_missing"
    assert _state_snapshot(inventory_engine) == snapshot


def test_abandon_rejected_for_other_sources(inventory_engine):
    for code in ("nvd", "cisa_kev", "nginx_security"):
        with pytest.raises(recovery_module.RecoveryUnsupportedSourceError):
            recovery_module.abandon_session(
                inventory_engine, code, operator_reason=REASON, clock=FakeClock(NOW)
            )


def test_abandon_preserves_committed_records(inventory_engine):
    clock = _seed_committed_page_failure(inventory_engine)
    records_before = _state_snapshot(inventory_engine)["source_record"]
    revisions_before = _state_snapshot(inventory_engine)["source_record_revision"]
    runs_before = _state_snapshot(inventory_engine)["source_run"]

    recovery_module.abandon_session(
        inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
    )

    snapshot_after = _state_snapshot(inventory_engine)
    assert snapshot_after["source_record"] == records_before
    assert snapshot_after["source_record_revision"] == revisions_before
    assert snapshot_after["source_run"] == runs_before
    assert len(snapshot_after["source_record"]) == 1
    assert _page_error_row(inventory_engine) is None


# -- audit/state atomicity ---------------------------------------------------------


def test_recovery_mutations_are_atomic_with_the_audit_event(
    inventory_engine, monkeypatch
):
    clock = _seed_two_failures(inventory_engine)
    snapshot = _state_snapshot(inventory_engine)

    def _explode(*args, **kwargs):
        raise RuntimeError("audit insert failed")

    monkeypatch.setattr(recovery_module, "_insert_audit_event", _explode)

    # A failed audit insert rolls the state mutation back with it.
    with pytest.raises(RuntimeError):
        recovery_module.retry_page(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
        )
    assert _state_snapshot(inventory_engine) == snapshot
    assert _sync_state_row(inventory_engine)[1] == 1

    with pytest.raises(RuntimeError):
        recovery_module.abandon_session(
            inventory_engine, SOURCE_CODE, operator_reason=REASON, clock=clock
        )
    assert _state_snapshot(inventory_engine) == snapshot
    assert _sync_state_row(inventory_engine)[1] == 1
