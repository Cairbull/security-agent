import pytest

from security_agent.sync.sleeper import FakeSleeper, SystemSleeper


def test_fake_sleeper_records_requested_durations_without_clock_dependency():
    sleeper = FakeSleeper()

    sleeper.sleep(10)
    sleeper.sleep(0)
    sleeper.sleep(2.5)

    assert sleeper.requested_sleeps == [10.0, 0.0, 2.5]


@pytest.mark.parametrize("seconds", [-1, -0.5, float("inf"), float("nan"), True])
def test_fake_sleeper_rejects_invalid_durations(seconds):
    with pytest.raises((TypeError, ValueError)):
        FakeSleeper().sleep(seconds)


def test_system_sleeper_delegates_to_time_sleep(monkeypatch):
    calls = []
    monkeypatch.setattr("security_agent.sync.sleeper.time.sleep", calls.append)

    SystemSleeper().sleep(0.25)

    assert calls == [0.25]


@pytest.mark.parametrize("seconds", [-1, float("inf"), float("nan"), True])
def test_system_sleeper_rejects_invalid_duration_before_sleep(monkeypatch, seconds):
    calls = []
    monkeypatch.setattr("security_agent.sync.sleeper.time.sleep", calls.append)

    with pytest.raises((TypeError, ValueError)):
        SystemSleeper().sleep(seconds)

    assert calls == []
