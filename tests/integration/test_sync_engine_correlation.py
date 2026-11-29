import logging

import pytest
from sqlalchemy import insert, select

from security_agent.collectors.contracts import CollectorPage, RawSourceRecord
from security_agent.inventory.models import utc_timestamp
from security_agent.sources.models import (
    Source,
    SourceRecord,
    SourceRecordRevision,
    SourceRun,
    SourceSyncState,
)
from security_agent.sources.store import set_source_enabled
from security_agent.sync import SyncExecutionError
from security_agent.sync.engine import run_source_sync
from security_agent.vulnerability.models import (
    Vulnerability,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)


class _OnePageCollector:
    def __init__(self, source_code, records):
        self.source_code = source_code
        self._page = CollectorPage(tuple(records), "next-page", True)

    def fetch_page(self, cursor=None, context=None):
        return CollectorPage(
            self._page.records,
            f"next-{cursor or 'start'}",
            self._page.has_more,
        )


def _register_future_source(engine, source_code="future_source"):
    with engine.begin() as connection:
        source_id = connection.execute(
            insert(Source.__table__)
            .values(
                code=source_code,
                name="Future source",
                source_type="vendor_advisory",
                provider="Test provider",
                enabled=True,
            )
            .returning(Source.id)
        ).scalar_one()
        connection.execute(
            insert(SourceSyncState.__table__).values(
                source_id=source_id,
                status="never_run",
                consecutive_failures=0,
                needs_review=False,
                updated_at=utc_timestamp(),
            )
        )
    return source_id


def _run_page(engine, source_code, records):
    return run_source_sync(
        engine,
        _OnePageCollector(source_code, records),
        max_pages=1,
    )


def _source_id(engine, source_code):
    with engine.connect() as connection:
        return connection.execute(
            select(Source.id).where(Source.code == source_code)
        ).scalar_one()


def _counts(engine, source_code):
    source_id = _source_id(engine, source_code)
    with engine.connect() as connection:
        return (
            len(
                connection.execute(
                    select(SourceRecord.id).where(SourceRecord.source_id == source_id)
                ).all()
            ),
            len(
                connection.execute(
                    select(SourceRecordRevision.id).where(
                        SourceRecordRevision.source_id == source_id
                    )
                ).all()
            ),
            len(connection.execute(select(Vulnerability.id)).all()),
            len(connection.execute(select(VulnerabilityIdentifier.id)).all()),
            len(connection.execute(select(VulnerabilitySourceRecord.id)).all()),
        )


def _latest_run(engine, source_id):
    with engine.connect() as connection:
        return connection.execute(
            select(
                SourceRun.status,
                SourceRun.records_received,
                SourceRun.records_processed,
                SourceRun.records_created,
                SourceRun.records_updated,
                SourceRun.error_code,
            )
            .where(SourceRun.source_id == source_id)
            .order_by(SourceRun.id.desc())
            .limit(1)
        ).one()


def test_sync_page_persists_source_data_correlation_counters_and_checkpoint(
    inventory_engine,
):
    set_source_enabled(inventory_engine, "nvd", True)

    result = _run_page(
        inventory_engine,
        "nvd",
        [RawSourceRecord("source-local-key", {"id": "CVE-2026-20101"})],
    )

    assert result.status == "succeeded"
    assert (result.records_received, result.records_processed) == (1, 1)
    assert (result.records_created, result.records_updated) == (1, 0)
    assert result.next_cursor == "next-start"
    assert _counts(inventory_engine, "nvd") == (1, 1, 1, 1, 1)
    source_id = _source_id(inventory_engine, "nvd")
    run = _latest_run(inventory_engine, source_id)
    assert run == ("succeeded", 1, 1, 1, 0, None)
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one() == "next-start"
        stored = connection.execute(
            select(
                VulnerabilityIdentifier.namespace,
                VulnerabilityIdentifier.value,
                VulnerabilitySourceRecord.source_record_id,
                VulnerabilitySourceRecord.source_record_revision_id,
            )
            .join(
                VulnerabilitySourceRecord,
                VulnerabilitySourceRecord.vulnerability_identifier_id
                == VulnerabilityIdentifier.id,
            )
        ).one()
    assert stored[0:2] == ("cve", "CVE-2026-20101")
    assert stored[2] is not None and stored[3] is not None


@pytest.mark.parametrize(
    ("source_code", "external_id", "payload", "expected_status", "diagnostic"),
    [
        (
            "nginx_security",
            "CORE:CORE-20102",
            {"attributes": {"core": "CORE-20102"}},
            "no_identifier",
            False,
        ),
        (
            "nvd",
            "nvd-invalid-id",
            {"id": "not-a-cve", "description": "PRIVATE-PAYLOAD-MARKER"},
            "invalid_identifier",
            True,
        ),
        (
            "future_source",
            "future-20103",
            {"id": "CVE-2026-20103"},
            "unsupported_source",
            True,
        ),
    ],
)
def test_expected_correlation_skip_commits_page_without_vulnerability(
    inventory_engine, caplog, source_code, external_id, payload, expected_status, diagnostic
):
    if source_code == "future_source":
        _register_future_source(inventory_engine)
    else:
        set_source_enabled(inventory_engine, source_code, True)
    caplog.set_level(logging.WARNING, logger="security_agent.sync.engine")

    result = _run_page(
        inventory_engine,
        source_code,
        [RawSourceRecord(external_id, payload)],
    )

    assert result.status == "succeeded"
    assert (result.records_received, result.records_processed) == (1, 1)
    assert result.next_cursor == "next-start"
    counts = _counts(inventory_engine, source_code)
    assert counts[:2] == (1, 1)
    assert counts[2:] == (0, 0, 0)
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "security_agent.sync.engine"
        and "Vulnerability correlation skipped" in record.getMessage()
    ]
    assert bool(messages) is diagnostic
    if diagnostic:
        assert len(messages) == 1
        assert "source_code={}".format(source_code) in messages[0]
        assert "status={}".format(expected_status) in messages[0]
        assert "source_record_ids=" in messages[0]
        assert "revision_ids=" in messages[0]
        assert "PRIVATE-PAYLOAD-MARKER" not in messages[0]


def test_repeated_skip_reasons_are_aggregated_and_logging_failure_is_nonfatal(
    inventory_engine, caplog, monkeypatch
):
    import security_agent.sync.engine as sync_engine

    set_source_enabled(inventory_engine, "nvd", True)
    caplog.set_level(logging.WARNING, logger=sync_engine.__name__)
    result = _run_page(
        inventory_engine,
        "nvd",
        [
            RawSourceRecord("invalid-one", {"id": "bad-one"}),
            RawSourceRecord("invalid-two", {"id": "bad-two"}),
        ],
    )

    assert result.status == "succeeded"
    messages = [
        record.getMessage()
        for record in caplog.records
        if "Vulnerability correlation skipped" in record.getMessage()
    ]
    assert len(messages) == 1
    assert "count=2" in messages[0]

    def fail_logging(*args, **kwargs):
        raise RuntimeError("injected logger failure")

    monkeypatch.setattr(sync_engine.logger, "warning", fail_logging)
    second = _run_page(
        inventory_engine,
        "nvd",
        [RawSourceRecord("invalid-three", {"id": "bad-three"})],
    )
    assert second.status == "succeeded"
    assert _counts(inventory_engine, "nvd")[:2] == (3, 3)
    assert _counts(inventory_engine, "nvd")[2:] == (0, 0, 0)


def test_skip_diagnostic_is_not_emitted_when_page_transaction_rolls_back(
    inventory_engine, caplog
):
    set_source_enabled(inventory_engine, "nvd", True)
    caplog.set_level(logging.WARNING, logger="security_agent.sync.engine")
    with inventory_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER reject_page_counters "
            "BEFORE UPDATE OF records_received ON source_run "
            "WHEN NEW.records_received > OLD.records_received "
            "BEGIN SELECT RAISE(ABORT, 'injected page failure'); END"
        )

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "nvd",
            [RawSourceRecord("invalid-before-failure", {"id": "bad"})],
        )

    assert error.value.error_code == "DATABASE_ERROR"
    assert _counts(inventory_engine, "nvd") == (0, 0, 0, 0, 0)
    messages = [
        record.getMessage()
        for record in caplog.records
        if "Vulnerability correlation skipped" in record.getMessage()
    ]
    assert messages == []


def test_reprocessing_unchanged_revision_is_idempotent(inventory_engine):
    set_source_enabled(inventory_engine, "nvd", True)
    collector_record = RawSourceRecord("repeat-record", {"id": "CVE-2026-20201"})

    first = _run_page(inventory_engine, "nvd", [collector_record])
    second = _run_page(inventory_engine, "nvd", [collector_record])

    assert first.status == second.status == "succeeded"
    assert _counts(inventory_engine, "nvd") == (1, 1, 1, 1, 1)
    assert second.records_processed == 1
    assert second.records_created == second.records_updated == 0


def test_new_revision_with_changed_cves_preserves_old_evidence(inventory_engine):
    set_source_enabled(inventory_engine, "nginx_security", True)
    first = _run_page(
        inventory_engine,
        "nginx_security",
        [
            RawSourceRecord(
                "CORE:CORE-20202",
                {"attributes": {"cve": "CVE-2026-20202"}},
            )
        ],
    )
    second = _run_page(
        inventory_engine,
        "nginx_security",
        [
            RawSourceRecord(
                "CORE:CORE-20202",
                {"attributes": {"cve": ["CVE-2026-20203", "CVE-2026-20204"]}},
            )
        ],
    )

    assert first.status == second.status == "succeeded"
    assert second.records_updated == 1
    assert _counts(inventory_engine, "nginx_security") == (1, 2, 3, 3, 3)
    with inventory_engine.connect() as connection:
        values = connection.execute(
            select(
                VulnerabilitySourceRecord.source_record_revision_id,
                VulnerabilityIdentifier.value,
            )
            .join(
                VulnerabilityIdentifier,
                VulnerabilityIdentifier.id
                == VulnerabilitySourceRecord.vulnerability_identifier_id,
            )
            .order_by(VulnerabilitySourceRecord.source_record_revision_id,
                      VulnerabilityIdentifier.value)
        ).all()
    assert [value for _, value in values] == [
        "CVE-2026-20202",
        "CVE-2026-20203",
        "CVE-2026-20204",
    ]
    assert values[0][0] != values[1][0] == values[2][0]


def test_correlation_integrity_error_rolls_back_page_and_maps_to_database_error(
    inventory_engine,
):
    set_source_enabled(inventory_engine, "nvd", True)
    with inventory_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER fail_second_correlation "
            "BEFORE INSERT ON vulnerability_source_record "
            "WHEN (SELECT value FROM vulnerability_identifier "
            "WHERE id = NEW.vulnerability_identifier_id) = 'CVE-2026-20302' "
            "BEGIN SELECT RAISE(ABORT, 'injected correlation failure'); END"
        )

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "nvd",
            [
                RawSourceRecord("first-record", {"id": "CVE-2026-20301"}),
                RawSourceRecord("second-record", {"id": "CVE-2026-20302"}),
            ],
        )

    assert error.value.error_code == "DATABASE_ERROR"
    source_id = _source_id(inventory_engine, "nvd")
    assert _counts(inventory_engine, "nvd") == (0, 0, 0, 0, 0)
    run = _latest_run(inventory_engine, source_id)
    assert run == ("failed", 0, 0, 0, 0, "DATABASE_ERROR")
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one() is None


def test_unexpected_correlation_error_rolls_back_page_without_being_masked(
    inventory_engine, monkeypatch
):
    from security_agent.vulnerability.correlation import CorrelationService

    set_source_enabled(inventory_engine, "nvd", True)
    correlate = CorrelationService.correlate
    calls = 0

    def fail_on_second_record(self, connection, *, source_record_id, source_record_revision_id):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("injected unexpected correlation failure")
        return correlate(
            self,
            connection,
            source_record_id=source_record_id,
            source_record_revision_id=source_record_revision_id,
        )

    monkeypatch.setattr(CorrelationService, "correlate", fail_on_second_record)

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "nvd",
            [
                RawSourceRecord("first-record", {"id": "CVE-2026-20401"}),
                RawSourceRecord("second-record", {"id": "CVE-2026-20402"}),
            ],
        )

    assert error.value.error_code == "SYNC_INTERNAL_ERROR"
    assert calls == 2
    assert _counts(inventory_engine, "nvd") == (0, 0, 0, 0, 0)
    source_id = _source_id(inventory_engine, "nvd")
    run = _latest_run(inventory_engine, source_id)
    assert run == ("failed", 0, 0, 0, 0, "SYNC_INTERNAL_ERROR")
    with inventory_engine.connect() as connection:
        cursor = connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one()
    assert cursor is None
