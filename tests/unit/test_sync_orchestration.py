from security_agent.sync.errors import SyncStaleDecisionError
from security_agent.sync.models import SyncResult
from security_agent.sync.orchestration import run_scheduled_sync
from security_agent.sync.scheduler_models import (
    ScheduleAction,
    ScheduleDecision,
    SchedulerState,
)


class _Repository:
    def __init__(self, states):
        self.states = states

    def list_states(self):
        return self.states


class _Scheduler:
    def __init__(self, decisions):
        self.decisions = decisions

    def schedule(self, states):
        return self.decisions


def _state(source_id):
    return SchedulerState(
        source_id=source_id,
        source_code="nvd",
        source_enabled=True,
        needs_review=False,
        page_error=None,
    )


def test_orchestration_skips_stale_and_continues_to_next_source(monkeypatch):
    import security_agent.sync.orchestration as orchestration

    states = [_state(1), _state(2)]
    decisions = [
        ScheduleDecision(1, ScheduleAction.START_INITIAL),
        ScheduleDecision(2, ScheduleAction.START_INITIAL),
    ]
    calls = []

    def execute(engine, collector, *, decision, policy, clock, sleeper):
        calls.append(decision.source_id)
        if decision.source_id == 1:
            raise SyncStaleDecisionError("stale")
        return SyncResult("nvd", 1, "succeeded", 0, 0, 0, 0, None, False)

    monkeypatch.setattr(orchestration, "run_source_sync", execute)
    outcomes = run_scheduled_sync(
        object(),
        _Repository(states),
        _Scheduler(decisions),
        {"nvd": object()},
        policy=object(),
        clock=object(),
    )

    assert calls == [1, 2]
    assert outcomes[0].skipped is True
    assert outcomes[0].error is None
    assert outcomes[1].result.source_code == "nvd"


def test_orchestration_skips_non_runnable_decisions(monkeypatch):
    import security_agent.sync.orchestration as orchestration

    states = [_state(1)]
    decision = ScheduleDecision(1, ScheduleAction.NOT_DUE)
    monkeypatch.setattr(
        orchestration,
        "run_source_sync",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("called")),
    )
    outcomes = run_scheduled_sync(
        object(),
        _Repository(states),
        _Scheduler([decision]),
        {},
        policy=object(),
        clock=object(),
    )
    assert outcomes[0].skipped is True
    assert outcomes[0].skip_reason == "NOT_DUE"


def test_repository_read_error_propagates():
    class BrokenRepository:
        def list_states(self):
            raise RuntimeError("read failed")

    try:
        run_scheduled_sync(
            object(), BrokenRepository(), object(), {}, policy=object(), clock=object()
        )
    except RuntimeError as error:
        assert str(error) == "read failed"
    else:
        raise AssertionError("repository failure must propagate")
