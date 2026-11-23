"""Sequential scheduling and execution entry point."""

from dataclasses import dataclass
from typing import Mapping

from sqlalchemy.engine import Engine

from security_agent.collectors.contracts import Collector
from security_agent.sync.clock import Clock
from security_agent.sync.engine import run_source_sync
from security_agent.sync.errors import SyncNeedsReviewError, SyncStaleDecisionError
from security_agent.sync.models import SyncResult
from security_agent.sync.policy import SyncPolicy
from security_agent.sync.scheduler import SchedulerRepository, SyncScheduler
from security_agent.sync.scheduler_models import ScheduleAction, ScheduleDecision
from security_agent.sync.sleeper import Sleeper, SystemSleeper


_RUNNABLE_ACTIONS = frozenset(
    {
        ScheduleAction.RETRY_PAGE,
        ScheduleAction.CONTINUE_SESSION,
        ScheduleAction.START_INITIAL,
        ScheduleAction.START_INCREMENTAL,
        ScheduleAction.START_RECONCILIATION,
    }
)


@dataclass(frozen=True)
class SourceSyncOutcome:
    """One source's scheduled result, including skips and isolated failures."""

    decision: ScheduleDecision
    result: SyncResult | None = None
    error: Exception | None = None
    skip_reason: str | None = None

    @property
    def skipped(self) -> bool:
        return self.result is None and self.error is None


def run_scheduled_sync(
    engine: Engine,
    repository: SchedulerRepository,
    scheduler: SyncScheduler,
    collectors: Mapping[str, Collector],
    *,
    policy: SyncPolicy,
    clock: Clock,
    sleeper: Sleeper | None = None,
) -> list[SourceSyncOutcome]:
    """Schedule registered sources and run eligible decisions sequentially.

    Repository and scheduling errors propagate. A failure for one runnable
    source is recorded in its outcome and does not stop later sources.
    """
    states = repository.list_states()
    decisions = scheduler.schedule(states)
    sleeper = sleeper or SystemSleeper()
    outcomes: list[SourceSyncOutcome] = []
    states_by_id = {state.source_id: state for state in states}
    for decision in decisions:
        if decision.action not in _RUNNABLE_ACTIONS:
            outcomes.append(
                SourceSyncOutcome(decision=decision, skip_reason=decision.action.value)
            )
            continue
        state = states_by_id[decision.source_id]
        try:
            collector = collectors[state.source_code]
            result = run_source_sync(
                engine,
                collector,
                decision=decision,
                policy=policy,
                clock=clock,
                sleeper=sleeper,
            )
        except (SyncNeedsReviewError, SyncStaleDecisionError) as error:
            outcomes.append(
                SourceSyncOutcome(decision=decision, skip_reason=str(error))
            )
        except Exception as error:
            outcomes.append(SourceSyncOutcome(decision=decision, error=error))
        else:
            outcomes.append(SourceSyncOutcome(decision=decision, result=result))
    return outcomes


__all__ = ["SourceSyncOutcome", "run_scheduled_sync"]
