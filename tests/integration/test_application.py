from datetime import datetime, timezone

import httpx
import pytest
from sqlalchemy import text

from security_agent import application
from security_agent.config import Settings
from security_agent.sync.clock import FakeClock
from security_agent.sync.models import SyncResult
from security_agent.sync.scheduler_models import ScheduleAction


NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)


def _settings(database_path):
    return Settings.from_env({"SECURITY_AGENT_DATABASE_PATH": str(database_path)})


def _set_nvd_state(engine, *, enabled=True, needs_review=False, updates=None):
    updates = updates or {}
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE source SET enabled = :enabled WHERE code = 'nvd'"),
            {"enabled": enabled},
        )
        assignments = ["needs_review = :needs_review"]
        assignments.extend("{} = :{}".format(name, name) for name in updates)
        connection.execute(
            text(
                "UPDATE source_sync_state SET {} WHERE source_id = "
                "(SELECT id FROM source WHERE code = 'nvd')".format(
                    ", ".join(assignments)
                )
            ),
            {"needs_review": needs_review, **updates},
        )


def _track_engine_disposal(monkeypatch):
    original_factory = application.create_sqlite_engine
    engines = []
    disposed = []

    def factory(path):
        engine = original_factory(path)
        original_dispose = engine.dispose

        def dispose():
            disposed.append(engine)
            original_dispose()

        engine.dispose = dispose
        engines.append(engine)
        return engine

    monkeypatch.setattr(application, "create_sqlite_engine", factory)
    return engines, disposed


def test_runnable_action_calls_sync_with_decision_and_closes_resources(
    inventory_database, inventory_engine, monkeypatch
):
    _set_nvd_state(inventory_engine)
    settings = _settings(inventory_database)
    clock = FakeClock(NOW)
    monkeypatch.setattr(application, "SystemClock", lambda: clock)
    scheduler_clocks = []
    scheduler_type = application.SyncScheduler

    def create_scheduler(policy, actual_clock):
        scheduler_clocks.append(actual_clock)
        return scheduler_type(policy, actual_clock)

    monkeypatch.setattr(application, "SyncScheduler", create_scheduler)
    engines, disposed = _track_engine_disposal(monkeypatch)
    clients = []
    factory_settings = []

    def create_client(actual_settings):
        factory_settings.append(actual_settings)
        client = httpx.Client(
            transport=httpx.MockTransport(
                lambda request: pytest.fail(
                    "Unexpected HTTP request: {}".format(request)
                )
            )
        )
        clients.append(client)
        return client

    monkeypatch.setattr(application, "create_nvd_http_client", create_client)
    calls = []

    def run(engine, collector, **kwargs):
        calls.append((engine, collector, kwargs))
        assert not clients[0].is_closed
        return SyncResult(
            source_code="nvd",
            source_run_id=1,
            status="succeeded",
            records_received=0,
            records_processed=0,
            records_created=0,
            records_updated=0,
            next_cursor=None,
            more_pages=False,
        )

    monkeypatch.setattr(application, "run_source_sync", run)

    result = application.run_nvd_sync(settings)

    assert result.decision.action is ScheduleAction.START_INITIAL
    assert result.sync_result is not None
    assert result.sync_result.source_code == "nvd"
    assert factory_settings == [settings]
    assert len(calls) == 1
    engine, collector, kwargs = calls[0]
    assert engine is engines[0]
    assert collector.source_code == "nvd"
    assert collector._client is clients[0]
    assert kwargs["decision"] == result.decision
    assert kwargs["policy"] is settings.sync_policy
    assert kwargs["clock"] is clock
    assert scheduler_clocks == [clock]
    assert collector._network_policy is settings.sync_policy.network
    assert clients[0].is_closed
    assert disposed == engines


@pytest.mark.parametrize(
    ("enabled", "needs_review", "updates", "expected_action"),
    [
        (
            True,
            False,
            {
                "data_watermark": "2026-01-10T00:00:00Z",
                "last_initial_completed_at": "2099-01-01T00:00:00Z",
            },
            ScheduleAction.NOT_DUE,
        ),
        (False, False, {}, ScheduleAction.SOURCE_DISABLED),
        (True, True, {}, ScheduleAction.NEEDS_REVIEW),
    ],
)
def test_non_runnable_actions_do_not_create_client_or_collector(
    inventory_database,
    inventory_engine,
    monkeypatch,
    enabled,
    needs_review,
    updates,
    expected_action,
):
    _set_nvd_state(
        inventory_engine,
        enabled=enabled,
        needs_review=needs_review,
        updates=updates,
    )
    monkeypatch.setattr(
        application,
        "create_nvd_http_client",
        lambda _settings: pytest.fail("HTTP client should not be created."),
    )
    monkeypatch.setattr(
        application,
        "NvdCollector",
        lambda *_args, **_kwargs: pytest.fail("Collector should not be created."),
    )
    monkeypatch.setattr(
        application,
        "run_source_sync",
        lambda *_args, **_kwargs: pytest.fail("Sync should not be run."),
    )

    result = application.run_nvd_sync(_settings(inventory_database))

    assert result.decision.action is expected_action
    assert result.sync_result is None


def test_missing_nvd_source_raises_clear_error_and_closes_engine(
    inventory_database, monkeypatch
):
    class MissingNvdRepository:
        def __init__(self, _engine):
            pass

        def get_state(self, source_code):
            assert source_code == "nvd"
            return None

    monkeypatch.setattr(
        application, "SqliteSchedulerRepository", MissingNvdRepository
    )
    engines, disposed = _track_engine_disposal(monkeypatch)

    with pytest.raises(
        application.NvdSourceNotRegisteredError,
        match="NVD source is not registered",
    ):
        application.run_nvd_sync(_settings(inventory_database))

    assert disposed == engines


def test_missing_ubuntu_oval_source_raises_clear_error_and_closes_engine(
    inventory_database, monkeypatch
):
    class MissingUbuntuOvalRepository:
        def __init__(self, _engine):
            pass

        def get_state(self, source_code):
            assert source_code == "ubuntu_oval_cve_resolute"
            return None

    monkeypatch.setattr(
        application, "SqliteSchedulerRepository", MissingUbuntuOvalRepository
    )
    engines, disposed = _track_engine_disposal(monkeypatch)

    with pytest.raises(
        application.UbuntuOvalSourceNotRegisteredError,
        match="Ubuntu OVAL source is not registered",
    ):
        application.run_ubuntu_oval_sync(_settings(inventory_database))

    assert disposed == engines


def test_engine_and_http_client_close_when_sync_raises(
    inventory_database, inventory_engine, monkeypatch
):
    _set_nvd_state(inventory_engine)
    settings = _settings(inventory_database)
    engines, disposed = _track_engine_disposal(monkeypatch)
    clients = []

    def create_client(_settings):
        client = httpx.Client(transport=httpx.MockTransport(lambda _request: None))
        clients.append(client)
        return client

    monkeypatch.setattr(application, "create_nvd_http_client", create_client)
    monkeypatch.setattr(
        application,
        "run_source_sync",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("sync failed")),
    )

    with pytest.raises(RuntimeError, match="sync failed"):
        application.run_nvd_sync(settings)

    assert len(clients) == 1
    assert clients[0].is_closed
    assert disposed == engines


def test_missing_database_is_not_created_or_opened(tmp_path, monkeypatch):
    database_path = tmp_path / "missing" / "nvd.sqlite3"
    settings = _settings(database_path)
    monkeypatch.setattr(
        application,
        "create_sqlite_engine",
        lambda _path: pytest.fail("Engine should not be created."),
    )

    with pytest.raises(
        FileNotFoundError, match="(?i)configured Security Agent database"
    ):
        application.run_nvd_sync(settings)

    assert not database_path.exists()
    assert not database_path.parent.exists()
