from dataclasses import FrozenInstanceError, fields
from datetime import datetime, timedelta, timezone

import pytest

from security_agent.sync.clock import FakeClock
from security_agent.sync.policy import SchedulePolicy, SyncPolicy
from security_agent.sync.scheduler import SchedulerRepository, SyncScheduler
from security_agent.sync.scheduler_models import (
    PageErrorState,
    ScheduleAction,
    ScheduleDecision,
    SchedulerState,
)
from security_agent.sync.session_state import ActiveSyncSession, SESSION_FORMAT_VERSION


NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)


def _active_session(**overrides):
    values = {
        "version": SESSION_FORMAT_VERSION,
        "session_id": "session-1",
        "mode": "initial",
        "phase": "initial_history",
        "window_index": 0,
        "window_start": NOW - timedelta(days=30),
        "window_end": NOW,
        "created_at": NOW - timedelta(days=30),
        "historical_start": NOW - timedelta(days=30),
        "history_upper_bound": NOW,
    }
    values.update(overrides)
    return ActiveSyncSession(**values)


def _state(source_id=1, **overrides):
    values = {
        "source_id": source_id,
        "source_code": "nvd",
        "source_enabled": True,
        "needs_review": False,
        "page_error": None,
    }
    values.update(overrides)
    return SchedulerState(**values)


def _scheduler(clock=None, policy=None):
    return SyncScheduler(
        policy=policy or SyncPolicy(),
        clock=clock or FakeClock(NOW),
    )


def _action(scheduler, state):
    return scheduler.schedule([state])[0]


def test_disabled_source_takes_priority_over_active_session():
    decision = _action(
        _scheduler(),
        _state(source_enabled=False, active_sync_session=_active_session()),
    )

    assert decision.action is ScheduleAction.SOURCE_DISABLED
    assert decision.session_id is None


def test_needs_review_takes_priority_over_active_session():
    decision = _action(
        _scheduler(),
        _state(needs_review=True, active_sync_session=_active_session()),
    )

    assert decision.action is ScheduleAction.NEEDS_REVIEW


def test_due_page_retry_takes_priority_over_active_session():
    decision = _action(
        _scheduler(),
        _state(
            active_sync_session=_active_session(),
            page_error=PageErrorState("page-key", 1, NOW),
        ),
    )

    assert decision.action is ScheduleAction.RETRY_PAGE
    assert decision.session_id == "session-1"
    assert decision.page_error_key == "page-key"


def test_future_page_retry_blocks_other_work_until_due():
    decision = _action(
        _scheduler(),
        _state(
            active_sync_session=_active_session(),
            page_error=PageErrorState("page-key", 1, NOW + timedelta(seconds=1)),
        ),
    )

    assert decision.action is ScheduleAction.NOT_DUE
    assert decision.reason == "waiting_for_page_retry"
    assert decision.session_id is None


def test_active_session_is_continued():
    decision = _action(
        _scheduler(), _state(active_sync_session=_active_session())
    )

    assert decision.action is ScheduleAction.CONTINUE_SESSION
    assert decision.session_id == "session-1"


def test_missing_data_watermark_starts_initial_even_with_timestamps():
    decision = _action(
        _scheduler(),
        _state(last_initial_completed_at=NOW - timedelta(days=1)),
    )

    assert decision.action is ScheduleAction.START_INITIAL


def test_incremental_starts_one_hour_after_initial_completion():
    state = _state(
        data_watermark=NOW - timedelta(days=5),
        last_initial_completed_at=NOW - timedelta(hours=1),
        last_reconciliation_completed_at=NOW,
    )

    assert _action(_scheduler(), state).action is ScheduleAction.START_INCREMENTAL


def test_incremental_uses_last_incremental_completion_when_available():
    state = _state(
        data_watermark=NOW - timedelta(days=5),
        last_initial_completed_at=NOW - timedelta(days=3),
        last_incremental_completed_at=NOW - timedelta(minutes=30),
        last_reconciliation_completed_at=NOW,
    )

    assert _action(_scheduler(), state).action is ScheduleAction.NOT_DUE


def test_reconciliation_starts_three_days_after_initial_if_incremental_not_due():
    state = _state(
        data_watermark=NOW - timedelta(days=5),
        last_initial_completed_at=NOW - timedelta(days=3),
        last_incremental_completed_at=NOW,
    )

    assert _action(_scheduler(), state).action is ScheduleAction.START_RECONCILIATION


def test_reconciliation_uses_its_completion_time_not_upper_bound():
    state = _state(
        data_watermark=NOW - timedelta(days=5),
        last_initial_completed_at=NOW - timedelta(days=10),
        last_incremental_completed_at=NOW,
        last_reconciliation_completed_at=NOW - timedelta(days=1),
        last_reconciliation_upper_bound=NOW - timedelta(days=30),
    )

    assert _action(_scheduler(), state).action is ScheduleAction.NOT_DUE


def test_incremental_wins_when_incremental_and_reconciliation_are_due():
    state = _state(
        data_watermark=NOW - timedelta(days=10),
        last_initial_completed_at=NOW - timedelta(days=5),
        last_incremental_completed_at=NOW - timedelta(hours=2),
        last_reconciliation_completed_at=NOW - timedelta(days=5),
    )

    assert _action(_scheduler(), state).action is ScheduleAction.START_INCREMENTAL


def test_incremental_keeps_priority_after_prior_failure_until_completion_moves():
    state = _state(
        data_watermark=NOW - timedelta(days=10),
        last_initial_completed_at=NOW - timedelta(days=5),
        last_incremental_completed_at=NOW - timedelta(hours=2),
        last_reconciliation_completed_at=NOW - timedelta(days=5),
    )

    decision = _action(_scheduler(), state)

    assert decision.action is ScheduleAction.START_INCREMENTAL


def test_due_boundary_is_inclusive():
    state = _state(
        data_watermark=NOW - timedelta(days=1),
        last_initial_completed_at=NOW - timedelta(seconds=3600),
        last_reconciliation_completed_at=NOW,
    )

    assert _action(_scheduler(), state).action is ScheduleAction.START_INCREMENTAL


def test_no_due_work_returns_not_due():
    state = _state(
        data_watermark=NOW,
        last_initial_completed_at=NOW,
        last_incremental_completed_at=NOW,
        last_reconciliation_completed_at=NOW,
    )

    assert _action(_scheduler(), state).action is ScheduleAction.NOT_DUE


def test_missing_completion_baselines_do_not_use_data_or_reconciliation_bounds():
    state = _state(
        data_watermark=NOW - timedelta(days=100),
        last_reconciliation_upper_bound=NOW - timedelta(days=100),
    )

    decision = _action(_scheduler(), state)

    assert decision.action is ScheduleAction.NOT_DUE
    assert decision.reason == "completion_timestamp_unavailable"


def test_cisa_kev_without_successful_snapshot_starts_initial_sync():
    decision = _action(_scheduler(), _state(source_code="cisa_kev"))

    assert decision.action is ScheduleAction.START_INITIAL
    assert decision.reason == "initial_full_snapshot_not_completed"


def test_cisa_kev_full_snapshot_is_due_from_last_success():
    decision = _action(
        _scheduler(),
        _state(
            source_code="cisa_kev",
            last_success_at=NOW - timedelta(seconds=86400),
        ),
    )

    assert decision.action is ScheduleAction.START_FULL_SNAPSHOT


def test_cisa_kev_waits_until_configured_interval_from_success():
    policy = SyncPolicy(
        schedule=SchedulePolicy(cisa_kev_full_snapshot_interval_seconds=3600)
    )
    decision = _action(
        _scheduler(policy=policy),
        _state(source_code="cisa_kev", last_success_at=NOW - timedelta(seconds=3599)),
    )

    assert decision.action is ScheduleAction.NOT_DUE
    assert decision.reason == "cisa_kev_full_snapshot_not_due"


def test_nginx_security_without_successful_snapshot_starts_initial_sync():
    decision = _action(_scheduler(), _state(source_code="nginx_security"))

    assert decision.action is ScheduleAction.START_INITIAL
    assert decision.reason == "initial_nginx_security_snapshot_not_completed"


def test_nginx_security_snapshot_interval_is_based_on_last_success():
    policy = SyncPolicy(
        schedule=SchedulePolicy(nginx_security_full_snapshot_interval_seconds=3600)
    )
    scheduler = _scheduler(policy=policy)
    last_success_at = NOW - timedelta(seconds=3600)

    due = _action(
        scheduler,
        _state(source_code="nginx_security", last_success_at=last_success_at),
    )
    waiting = _action(
        scheduler,
        _state(
            source_code="nginx_security",
            last_success_at=last_success_at + timedelta(seconds=1),
        ),
    )

    assert due.action is ScheduleAction.START_FULL_SNAPSHOT
    assert due.reason == "nginx_security_full_snapshot_interval_elapsed"
    assert waiting.action is ScheduleAction.NOT_DUE
    assert waiting.reason == "nginx_security_full_snapshot_not_due"


def test_ubuntu_oval_without_successful_snapshot_starts_initial_sync():
    decision = _action(_scheduler(), _state(source_code="ubuntu_oval_cve_resolute"))

    assert decision.action is ScheduleAction.START_INITIAL
    assert decision.reason == "initial_ubuntu_oval_snapshot_not_completed"


def test_ubuntu_oval_snapshot_interval_is_based_on_last_success():
    policy = SyncPolicy(
        schedule=SchedulePolicy(ubuntu_oval_full_snapshot_interval_seconds=3600)
    )
    scheduler = _scheduler(policy=policy)
    last_success_at = NOW - timedelta(seconds=3600)

    due = _action(
        scheduler,
        _state(source_code="ubuntu_oval_cve_resolute", last_success_at=last_success_at),
    )
    waiting = _action(
        scheduler,
        _state(
            source_code="ubuntu_oval_cve_resolute",
            last_success_at=last_success_at + timedelta(seconds=1),
        ),
    )

    assert due.action is ScheduleAction.START_FULL_SNAPSHOT
    assert due.reason == "ubuntu_oval_full_snapshot_interval_elapsed"
    assert waiting.action is ScheduleAction.NOT_DUE
    assert waiting.reason == "ubuntu_oval_full_snapshot_not_due"


def test_disabled_non_nvd_source_still_returns_disabled():
    decision = _action(
        _scheduler(), _state(source_code="cisa_kev", source_enabled=False)
    )

    assert decision.action is ScheduleAction.SOURCE_DISABLED


def test_decisions_are_isolated_and_preserve_input_order():
    states = [
        _state(8, source_code="cisa_kev"),
        _state(4, source_enabled=False),
        _state(12, needs_review=True),
        _state(2),
    ]

    decisions = _scheduler().schedule(states)

    assert [decision.source_id for decision in decisions] == [8, 4, 12, 2]
    assert [decision.action for decision in decisions] == [
        ScheduleAction.START_INITIAL,
        ScheduleAction.SOURCE_DISABLED,
        ScheduleAction.NEEDS_REVIEW,
        ScheduleAction.START_INITIAL,
    ]


def test_needs_review_on_one_source_does_not_block_another_source():
    decisions = _scheduler().schedule(
        [_state(1, needs_review=True), _state(2, source_code="cisa_kev")]
    )

    assert [decision.action for decision in decisions] == [
        ScheduleAction.NEEDS_REVIEW,
        ScheduleAction.START_INITIAL,
    ]


def test_monotonic_clock_value_does_not_affect_due_calculation():
    clock = FakeClock(NOW, initial_monotonic=0)
    scheduler = _scheduler(clock=clock)
    state = _state(
        data_watermark=NOW,
        last_initial_completed_at=NOW,
        last_incremental_completed_at=NOW,
        last_reconciliation_completed_at=NOW,
    )

    clock.advance_monotonic(10**6)

    assert _action(scheduler, state).action is ScheduleAction.NOT_DUE


def test_scheduler_reads_clock_once_for_each_decision_batch():
    class CountingClock:
        calls = 0

        def now(self):
            self.calls += 1
            return NOW

    clock = CountingClock()
    scheduler = _scheduler(clock=clock)

    scheduler.schedule([_state(1), _state(2)])

    assert clock.calls == 1


@pytest.mark.parametrize(
    "kwargs,exception,match",
    [
        ({"source_id": 0}, ValueError, "source_id"),
        ({"source_id": True}, TypeError, "source_id"),
        ({"source_code": "  "}, ValueError, "source_code"),
        ({"source_enabled": 1}, TypeError, "source_enabled"),
        ({"needs_review": 1}, TypeError, "needs_review"),
        ({"data_watermark": datetime(2026, 1, 1)}, ValueError, "data_watermark"),
        ({"page_error": object()}, TypeError, "page_error"),
        (
            {"page_error": PageErrorState("key", 1, NOW)},
            ValueError,
            "active sync session",
        ),
        (
            {
                "active_sync_session": _active_session(),
                "data_watermark": NOW,
            },
            ValueError,
            "initial session",
        ),
    ],
)
def test_scheduler_state_validates_values_and_consistency(kwargs, exception, match):
    with pytest.raises(exception, match=match):
        _state(**kwargs)


@pytest.mark.parametrize(
    "kwargs,exception",
    [
        ({"page_error_key": "  "}, ValueError),
        ({"failure_count": 0}, ValueError),
        ({"failure_count": True}, TypeError),
        ({"next_retry_at": datetime(2026, 1, 10)}, ValueError),
    ],
)
def test_page_error_state_validates_values(kwargs, exception):
    values = {
        "page_error_key": "key",
        "failure_count": 1,
        "next_retry_at": NOW,
    }
    values.update(kwargs)

    with pytest.raises(exception):
        PageErrorState(**values)


def test_scheduler_state_normalizes_all_timestamps_to_utc():
    offset = timezone(timedelta(hours=7))
    state = _state(
        data_watermark=NOW.astimezone(offset),
        last_initial_completed_at=NOW.astimezone(offset),
        last_incremental_completed_at=NOW.astimezone(offset),
        last_reconciliation_completed_at=NOW.astimezone(offset),
        last_reconciliation_upper_bound=NOW.astimezone(offset),
    )

    assert state.data_watermark.tzinfo is timezone.utc
    assert state.last_initial_completed_at.tzinfo is timezone.utc
    assert state.last_incremental_completed_at.tzinfo is timezone.utc
    assert state.last_reconciliation_completed_at.tzinfo is timezone.utc
    assert state.last_reconciliation_upper_bound.tzinfo is timezone.utc


def test_page_error_next_retry_time_is_normalized_to_utc():
    page_error = PageErrorState(
        "key", 1, NOW.astimezone(timezone(timedelta(hours=7)))
    )

    assert page_error.next_retry_at.tzinfo is timezone.utc


def test_scheduler_dtos_are_immutable_and_page_error_has_no_cursor_field():
    state = _state()
    page_error = PageErrorState("fingerprint", 1, NOW)

    with pytest.raises(FrozenInstanceError):
        state.source_code = "other"
    with pytest.raises(FrozenInstanceError):
        page_error.failure_count = 2
    assert "cursor" not in {field.name for field in fields(PageErrorState)}


def test_scheduler_state_requires_explicit_review_and_page_error_values():
    with pytest.raises(TypeError):
        SchedulerState(source_id=1, source_code="nvd", source_enabled=True)


def test_schedule_decision_requires_session_for_resume_actions():
    with pytest.raises(ValueError, match="session_id is required"):
        ScheduleDecision(1, ScheduleAction.CONTINUE_SESSION)


def test_schedule_decision_requires_page_error_key_only_for_retry():
    with pytest.raises(ValueError, match="page_error_key is required"):
        ScheduleDecision(1, ScheduleAction.RETRY_PAGE, session_id="session-1")
    with pytest.raises(ValueError, match="only valid for RETRY_PAGE"):
        ScheduleDecision(
            1,
            ScheduleAction.CONTINUE_SESSION,
            session_id="session-1",
            page_error_key="key",
        )
    with pytest.raises(ValueError, match="page_error_key is only valid"):
        ScheduleDecision(
            1,
            ScheduleAction.START_INITIAL,
            page_error_key="key",
        )


def test_repository_contract_is_read_only_and_exposes_state_reads():
    assert hasattr(SchedulerRepository, "list_states")
    assert hasattr(SchedulerRepository, "get_state")
    assert not hasattr(SchedulerRepository, "save_state")
