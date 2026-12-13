"""Immutable runtime policies for source synchronization."""

from dataclasses import dataclass, field


SUPPORTED_NVD_MAX_WINDOW_DAYS = 120


def _require_positive_int(value: int, name: str) -> None:
    if type(value) is not int:
        raise TypeError("{} must be an integer.".format(name))
    if value < 1:
        raise ValueError("{} must be positive.".format(name))


def _require_non_negative_int(value: int, name: str) -> None:
    if type(value) is not int:
        raise TypeError("{} must be an integer.".format(name))
    if value < 0:
        raise ValueError("{} must not be negative.".format(name))


@dataclass(frozen=True)
class SchedulePolicy:
    incremental_interval: int = 3600
    reconciliation_interval: int = 259200
    cisa_kev_full_snapshot_interval_seconds: int = 86400
    nginx_security_full_snapshot_interval_seconds: int = 86400
    ubuntu_oval_full_snapshot_interval_seconds: int = 86400

    def __post_init__(self) -> None:
        _require_positive_int(self.incremental_interval, "incremental_interval")
        _require_positive_int(
            self.reconciliation_interval, "reconciliation_interval"
        )
        _require_positive_int(
            self.cisa_kev_full_snapshot_interval_seconds,
            "cisa_kev_full_snapshot_interval_seconds",
        )
        _require_positive_int(
            self.nginx_security_full_snapshot_interval_seconds,
            "nginx_security_full_snapshot_interval_seconds",
        )
        _require_positive_int(
            self.ubuntu_oval_full_snapshot_interval_seconds,
            "ubuntu_oval_full_snapshot_interval_seconds",
        )


@dataclass(frozen=True)
class WindowPolicy:
    initial_overlap_days: int = 7
    max_window_days: int = SUPPORTED_NVD_MAX_WINDOW_DAYS
    incremental_overlap_days: int = 7
    reconciliation_lookback_days: int = 30
    reconciliation_overlap_days: int = 3

    def __post_init__(self) -> None:
        _require_non_negative_int(self.initial_overlap_days, "initial_overlap_days")
        _require_positive_int(self.max_window_days, "max_window_days")
        if self.max_window_days > SUPPORTED_NVD_MAX_WINDOW_DAYS:
            raise ValueError(
                "max_window_days must not exceed the supported NVD API limit of {} days.".format(
                    SUPPORTED_NVD_MAX_WINDOW_DAYS
                )
            )
        _require_non_negative_int(
            self.incremental_overlap_days, "incremental_overlap_days"
        )
        _require_positive_int(
            self.reconciliation_lookback_days, "reconciliation_lookback_days"
        )
        _require_non_negative_int(
            self.reconciliation_overlap_days, "reconciliation_overlap_days"
        )


@dataclass(frozen=True)
class ExecutionPolicy:
    max_pages_per_run: int = 100
    max_run_duration_seconds: int = 300
    lease_duration_seconds: int = 300

    def __post_init__(self) -> None:
        _require_positive_int(self.max_pages_per_run, "max_pages_per_run")
        _require_positive_int(
            self.max_run_duration_seconds, "max_run_duration_seconds"
        )
        _require_positive_int(self.lease_duration_seconds, "lease_duration_seconds")


@dataclass(frozen=True)
class NetworkPolicy:
    request_timeout_seconds: int = 30
    max_attempts: int = 3
    retry_delays_seconds: tuple[int, ...] = (10, 30)
    max_backoff_seconds: int = 60

    def __post_init__(self) -> None:
        _require_positive_int(self.request_timeout_seconds, "request_timeout_seconds")
        _require_positive_int(self.max_attempts, "max_attempts")
        if not isinstance(self.retry_delays_seconds, tuple):
            raise TypeError("retry_delays_seconds must be a tuple of integers.")
        if len(self.retry_delays_seconds) != self.max_attempts - 1:
            raise ValueError(
                "retry_delays_seconds must contain max_attempts - 1 values."
            )
        for index, delay in enumerate(self.retry_delays_seconds):
            _require_non_negative_int(delay, "retry_delays_seconds[{}]".format(index))
        _require_positive_int(self.max_backoff_seconds, "max_backoff_seconds")
        if any(delay > self.max_backoff_seconds for delay in self.retry_delays_seconds):
            raise ValueError(
                "retry delays must not exceed max_backoff_seconds."
            )


@dataclass(frozen=True)
class ErrorPolicy:
    parsing_retry_delay_seconds: int = 900
    parsing_failures_before_review: int = 2

    def __post_init__(self) -> None:
        _require_positive_int(
            self.parsing_retry_delay_seconds, "parsing_retry_delay_seconds"
        )
        _require_positive_int(
            self.parsing_failures_before_review,
            "parsing_failures_before_review",
        )


@dataclass(frozen=True)
class SyncPolicy:
    schedule: SchedulePolicy = field(default_factory=SchedulePolicy)
    window: WindowPolicy = field(default_factory=WindowPolicy)
    execution: ExecutionPolicy = field(default_factory=ExecutionPolicy)
    network: NetworkPolicy = field(default_factory=NetworkPolicy)
    error: ErrorPolicy = field(default_factory=ErrorPolicy)

    def __post_init__(self) -> None:
        for name, policy_type in (
            ("schedule", SchedulePolicy),
            ("window", WindowPolicy),
            ("execution", ExecutionPolicy),
            ("network", NetworkPolicy),
            ("error", ErrorPolicy),
        ):
            if not isinstance(getattr(self, name), policy_type):
                raise TypeError("{} must be a {}.".format(name, policy_type.__name__))

        if (
            self.network.request_timeout_seconds
            > self.execution.max_run_duration_seconds
        ):
            raise ValueError(
                "request_timeout_seconds must not exceed max_run_duration_seconds."
            )
        if (
            self.network.request_timeout_seconds
            > self.execution.lease_duration_seconds
        ):
            raise ValueError(
                "request_timeout_seconds must not exceed lease_duration_seconds."
            )


__all__ = [
    "ErrorPolicy",
    "ExecutionPolicy",
    "NetworkPolicy",
    "SchedulePolicy",
    "SyncPolicy",
    "WindowPolicy",
]
