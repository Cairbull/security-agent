from dataclasses import FrozenInstanceError

import pytest

from security_agent.sync.policy import (
    ErrorPolicy,
    ExecutionPolicy,
    NetworkPolicy,
    SchedulePolicy,
    SyncPolicy,
    WindowPolicy,
)


def test_policy_dataclasses_have_approved_defaults():
    policy = SyncPolicy()

    assert policy.schedule == SchedulePolicy(3600, 259200)
    assert policy.window == WindowPolicy(7, 120, 7, 30, 3)
    assert policy.execution == ExecutionPolicy(100, 300, 300)
    assert policy.network == NetworkPolicy(30, 3, (10, 30), 60)
    assert policy.error == ErrorPolicy(900, 2)


@pytest.mark.parametrize(
    "factory",
    [
        lambda: SchedulePolicy(incremental_interval=0),
        lambda: SchedulePolicy(reconciliation_interval=-1),
        lambda: SchedulePolicy(cisa_kev_full_snapshot_interval_seconds=0),
        lambda: SchedulePolicy(nginx_security_full_snapshot_interval_seconds=0),
        lambda: SchedulePolicy(incremental_interval=True),
        lambda: WindowPolicy(max_window_days=0),
        lambda: WindowPolicy(max_window_days=121),
        lambda: WindowPolicy(initial_overlap_days=-1),
        lambda: WindowPolicy(incremental_overlap_days=True),
        lambda: WindowPolicy(reconciliation_lookback_days=0),
        lambda: WindowPolicy(reconciliation_overlap_days=-1),
        lambda: ExecutionPolicy(max_pages_per_run=0),
        lambda: ExecutionPolicy(max_pages_per_run=True),
        lambda: ExecutionPolicy(max_run_duration_seconds=0),
        lambda: ExecutionPolicy(lease_duration_seconds=-1),
        lambda: NetworkPolicy(request_timeout_seconds=0),
        lambda: NetworkPolicy(max_attempts=0),
        lambda: NetworkPolicy(max_attempts=True),
        lambda: NetworkPolicy(retry_delays_seconds=[10, 30]),
        lambda: NetworkPolicy(retry_delays_seconds=(10,)),
        lambda: NetworkPolicy(retry_delays_seconds=(-1, 30)),
        lambda: NetworkPolicy(retry_delays_seconds=(10, True)),
        lambda: NetworkPolicy(max_backoff_seconds=0),
        lambda: NetworkPolicy(max_backoff_seconds=20),
        lambda: ErrorPolicy(parsing_retry_delay_seconds=0),
        lambda: ErrorPolicy(parsing_failures_before_review=-1),
    ],
)
def test_policy_rejects_invalid_values(factory):
    with pytest.raises((TypeError, ValueError)):
        factory()


def test_single_attempt_accepts_empty_retry_delay_tuple():
    network = NetworkPolicy(max_attempts=1, retry_delays_seconds=())

    assert network.max_attempts == 1
    assert network.retry_delays_seconds == ()


@pytest.mark.parametrize(
    "execution,network",
    [
        (ExecutionPolicy(max_run_duration_seconds=20), NetworkPolicy()),
        (ExecutionPolicy(lease_duration_seconds=20), NetworkPolicy()),
    ],
)
def test_sync_policy_rejects_timeout_longer_than_run_or_lease(execution, network):
    with pytest.raises(ValueError, match="request_timeout_seconds"):
        SyncPolicy(execution=execution, network=network)


def test_sync_policy_rejects_wrong_nested_policy_type():
    with pytest.raises(TypeError, match="schedule"):
        SyncPolicy(schedule=object())


def test_policies_are_immutable():
    policy = SyncPolicy()

    with pytest.raises(FrozenInstanceError):
        policy.execution.max_pages_per_run = 1
    with pytest.raises(FrozenInstanceError):
        policy.network = NetworkPolicy()
