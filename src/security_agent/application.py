"""Application composition for a targeted NVD synchronization run."""

from dataclasses import dataclass
from typing import Callable, Type

import httpx

from security_agent.collectors.cisa_kev import CisaKevCollector
from security_agent.collectors.nginx_security import NginxSecurityCollector
from security_agent.collectors.nvd import NvdCollector
from security_agent.collectors.nvd_http import create_nvd_http_client
from security_agent.config import Settings
from security_agent.db import create_sqlite_engine
from security_agent.sync.clock import SystemClock
from security_agent.sync.engine import run_source_sync
from security_agent.sync.models import SyncResult
from security_agent.sync.scheduler import SyncScheduler
from security_agent.sync.scheduler_models import ScheduleAction, ScheduleDecision
from security_agent.sync.scheduler_repository import SqliteSchedulerRepository


_RUNNABLE_ACTIONS = frozenset(
    {
        ScheduleAction.RETRY_PAGE,
        ScheduleAction.CONTINUE_SESSION,
        ScheduleAction.START_INITIAL,
        ScheduleAction.START_INCREMENTAL,
        ScheduleAction.START_RECONCILIATION,
        ScheduleAction.START_FULL_SNAPSHOT,
    }
)


@dataclass(frozen=True)
class NvdSyncResult:
    """Scheduler decision and optional result for a targeted NVD run."""

    decision: ScheduleDecision
    sync_result: SyncResult | None


@dataclass(frozen=True)
class CisaKevSyncResult:
    """Scheduler decision and optional result for a targeted CISA KEV run."""

    decision: ScheduleDecision
    sync_result: SyncResult | None


@dataclass(frozen=True)
class NginxSecuritySyncResult:
    """Scheduler decision and optional result for one NGINX snapshot run."""

    decision: ScheduleDecision
    sync_result: SyncResult | None


class NvdSourceNotRegisteredError(RuntimeError):
    """Raised when the NVD source is absent from the Source Registry."""


class CisaKevSourceNotRegisteredError(RuntimeError):
    """Raised when CISA KEV is absent from the Source Registry."""


class NginxSecuritySourceNotRegisteredError(RuntimeError):
    """Raised when NGINX Security is absent from the Source Registry."""


def create_cisa_kev_http_client(_settings: Settings) -> httpx.Client:
    """Create an unauthenticated CISA client; the composition root owns it."""
    return httpx.Client()


def create_nginx_security_http_client(_settings: Settings) -> httpx.Client:
    """Create an unauthenticated NGINX client owned by the composition root."""
    return httpx.Client()


def _run_source_sync(
    source_code: str,
    settings: Settings | None,
    *,
    collector_type,
    client_factory: Callable[[Settings], httpx.Client],
    not_registered_error: Type[RuntimeError],
) -> tuple[ScheduleDecision, SyncResult | None]:
    settings = Settings.from_env() if settings is None else settings
    if not isinstance(settings, Settings):
        raise TypeError("settings must be a Settings instance or None.")

    database_path = settings.database_path.expanduser()
    if not database_path.is_file():
        raise FileNotFoundError(
            "Configured Security Agent database does not exist: {}".format(
                database_path
            )
        )

    engine = create_sqlite_engine(database_path)
    try:
        repository = SqliteSchedulerRepository(engine)
        state = repository.get_state(source_code)
        if state is None:
            source_label = {
                "nvd": "NVD",
                "cisa_kev": "CISA KEV",
                "nginx_security": "NGINX Security",
            }.get(source_code, source_code)
            raise not_registered_error(
                "{} source is not registered in the configured Source Registry.".format(
                    source_label
                )
            )

        clock = SystemClock()
        scheduler = SyncScheduler(settings.sync_policy, clock)
        decision = scheduler.schedule([state])[0]
        if decision.action not in _RUNNABLE_ACTIONS:
            return decision, None

        with client_factory(settings) as client:
            collector = collector_type(
                settings.sync_policy.network,
                client=client,
            )
            sync_result = run_source_sync(
                engine,
                collector,
                decision=decision,
                policy=settings.sync_policy,
                clock=clock,
            )
        return decision, sync_result
    finally:
        engine.dispose()


def run_nvd_sync(settings: Settings | None = None) -> NvdSyncResult:
    """Schedule and run only NVD, owning its database and HTTP resources."""
    decision, sync_result = _run_source_sync(
        "nvd",
        settings,
        collector_type=NvdCollector,
        client_factory=create_nvd_http_client,
        not_registered_error=NvdSourceNotRegisteredError,
    )
    return NvdSyncResult(decision=decision, sync_result=sync_result)


def run_cisa_kev_sync(settings: Settings | None = None) -> CisaKevSyncResult:
    """Schedule and run only CISA KEV, owning its database and HTTP resources."""
    decision, sync_result = _run_source_sync(
        "cisa_kev",
        settings,
        collector_type=CisaKevCollector,
        client_factory=create_cisa_kev_http_client,
        not_registered_error=CisaKevSourceNotRegisteredError,
    )
    return CisaKevSyncResult(decision=decision, sync_result=sync_result)


def run_nginx_security_sync(
    settings: Settings | None = None,
) -> NginxSecuritySyncResult:
    """Schedule and run only NGINX Security, owning database and HTTP resources."""
    decision, sync_result = _run_source_sync(
        "nginx_security",
        settings,
        collector_type=NginxSecurityCollector,
        client_factory=create_nginx_security_http_client,
        not_registered_error=NginxSecuritySourceNotRegisteredError,
    )
    return NginxSecuritySyncResult(decision=decision, sync_result=sync_result)


__all__ = [
    "NvdSourceNotRegisteredError",
    "NvdSyncResult",
    "CisaKevSourceNotRegisteredError",
    "CisaKevSyncResult",
    "NginxSecuritySourceNotRegisteredError",
    "NginxSecuritySyncResult",
    "create_cisa_kev_http_client",
    "create_nginx_security_http_client",
    "run_cisa_kev_sync",
    "run_nginx_security_sync",
    "run_nvd_sync",
]
