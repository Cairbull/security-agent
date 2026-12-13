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
from security_agent.vulnerability.affected_product_persistence import (
    AffectedProductExtractionConflictError,
    AffectedProductPersistenceService,
)
from security_agent.vulnerability.correlation import CorrelationService
from security_agent.vulnerability.cisa_kev_affected_products import (
    CisaKevAffectedProductExtractionError,
    CisaKevAffectedProductExtractor,
)
from security_agent.vulnerability.models import (
    AffectedProductClaim,
    AffectedProductExtraction,
    Vulnerability,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)
from security_agent.vulnerability.nvd_cpe import NvdCpeExtractor
from security_agent.vulnerability.nginx_affected_products import (
    NginxAffectedProductExtractionError,
    NginxAffectedProductExtractor,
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


class _PagesCollector:
    def __init__(self, source_code, pages):
        self.source_code = source_code
        self._pages = list(pages)

    def fetch_page(self, cursor=None, context=None):
        return self._pages.pop(0)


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


def _vulnerability_id_for(engine, value):
    with engine.connect() as connection:
        return connection.execute(
            select(VulnerabilityIdentifier.vulnerability_id)
            .where(VulnerabilityIdentifier.namespace == "cve")
            .where(VulnerabilityIdentifier.value == value)
        ).scalar_one()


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
        [RawSourceRecord("CVE-2026-20101", {"id": "CVE-2026-20101"})],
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
    with inventory_engine.connect() as connection:
        extraction = connection.execute(
            select(
                AffectedProductExtraction.source_record_id,
                AffectedProductExtraction.source_record_revision_id,
                AffectedProductExtraction.extractor_code,
                AffectedProductExtraction.extractor_version,
                AffectedProductExtraction.status,
                AffectedProductExtraction.claims_count,
            )
        ).one()
        assert connection.execute(select(AffectedProductClaim.id)).all() == []
    assert extraction == (
        stored[2],
        stored[3],
        "nvd-cpe",
        "1",
        "completed",
        0,
    )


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
    collector_record = RawSourceRecord(
        "CVE-2026-20201", {"id": "CVE-2026-20201"}
    )

    first = _run_page(inventory_engine, "nvd", [collector_record])
    second = _run_page(inventory_engine, "nvd", [collector_record])

    assert first.status == second.status == "succeeded"
    assert _counts(inventory_engine, "nvd") == (1, 1, 1, 1, 1)
    assert second.records_processed == 1
    assert second.records_created == second.records_updated == 0


def test_sync_result_exposes_correlated_vulnerability_ids(inventory_engine):
    set_source_enabled(inventory_engine, "nvd", True)

    result = _run_page(
        inventory_engine,
        "nvd",
        [RawSourceRecord("CVE-2026-30101", {"id": "CVE-2026-30101"})],
    )

    vulnerability_id = _vulnerability_id_for(inventory_engine, "CVE-2026-30101")
    assert result.vulnerability_ids == (vulnerability_id,)


def test_unchanged_record_still_contributes_vulnerability_ids(inventory_engine):
    set_source_enabled(inventory_engine, "nvd", True)
    collector_record = RawSourceRecord(
        "CVE-2026-30102", {"id": "CVE-2026-30102"}
    )

    first = _run_page(inventory_engine, "nvd", [collector_record])
    second = _run_page(inventory_engine, "nvd", [collector_record])

    vulnerability_id = _vulnerability_id_for(inventory_engine, "CVE-2026-30102")
    assert first.vulnerability_ids == second.vulnerability_ids == (vulnerability_id,)


def test_multiple_identifiers_from_one_record_are_collected(inventory_engine):
    set_source_enabled(inventory_engine, "nginx_security", True)

    result = _run_page(
        inventory_engine,
        "nginx_security",
        [
            RawSourceRecord(
                "CORE:CORE-30103",
                {"attributes": {"cve": ["CVE-2026-30103", "CVE-2026-30104"]}},
            )
        ],
    )

    expected = (
        _vulnerability_id_for(inventory_engine, "CVE-2026-30103"),
        _vulnerability_id_for(inventory_engine, "CVE-2026-30104"),
    )
    assert result.vulnerability_ids == tuple(sorted(expected))


def test_duplicate_vulnerability_ids_across_pages_appear_once(inventory_engine):
    set_source_enabled(inventory_engine, "nginx_security", True)
    record = RawSourceRecord(
        "CORE:CORE-30105",
        {"attributes": {"cve": "CVE-2026-30105"}},
    )
    collector = _PagesCollector(
        "nginx_security",
        [
            CollectorPage((record,), "page-two", True),
            CollectorPage((record,), None, False),
        ],
    )

    result = run_source_sync(inventory_engine, collector, max_pages=2)

    vulnerability_id = _vulnerability_id_for(inventory_engine, "CVE-2026-30105")
    assert result.vulnerability_ids == (vulnerability_id,)
    assert result.records_processed == 2


def test_record_without_processed_identifiers_contributes_nothing(
    inventory_engine,
):
    set_source_enabled(inventory_engine, "nvd", True)

    result = _run_page(
        inventory_engine,
        "nvd",
        [
            RawSourceRecord("CVE-2026-30106", {"id": "CVE-2026-30106"}),
            RawSourceRecord("not-a-cve", {"id": "not-a-cve"}),
        ],
    )

    vulnerability_id = _vulnerability_id_for(inventory_engine, "CVE-2026-30106")
    assert result.vulnerability_ids == (vulnerability_id,)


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
                RawSourceRecord("CVE-2026-20301", {"id": "CVE-2026-20301"}),
                RawSourceRecord("CVE-2026-20302", {"id": "CVE-2026-20302"}),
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
                RawSourceRecord("CVE-2026-20401", {"id": "CVE-2026-20401"}),
                RawSourceRecord("CVE-2026-20402", {"id": "CVE-2026-20402"}),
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


def _cpe_match(product="widget", **overrides):
    match = {
        "vulnerable": True,
        "criteria": "cpe:2.3:a:acme:{}:1.0:*:*:en:*:*:*:*".format(product),
        "matchCriteriaId": "01234567-89ab-cdef-0123-456789abcdef",
    }
    match.update(overrides)
    return match


def _nvd_payload(cve_id, matches=None, *, configurations_present=True):
    payload = {"id": cve_id}
    if configurations_present:
        if matches is None:
            payload["configurations"] = []
        else:
            payload["configurations"] = [
                {
                    "operator": "OR",
                    "nodes": [{"operator": "OR", "cpeMatch": matches}],
                }
            ]
    return payload


def _nginx_payload(cve_id, *, good=None, vulnerable=None, **attributes):
    source_attributes = {"cve": cve_id, **attributes}
    if good is not None:
        source_attributes["good"] = good
    if vulnerable is not None:
        source_attributes["vulnerable"] = vulnerable
    return {
        "name": "Example NGINX advisory",
        "attributes": source_attributes,
        "patches": [],
    }


def _cisa_kev_payload(cve_id, *, vendor="Example Vendor", product="Example Product", **extra):
    return {
        "cveID": cve_id,
        "vendorProject": vendor,
        "product": product,
        **extra,
    }


def _affected_product_rows(engine):
    with engine.connect() as connection:
        extractions = connection.execute(
            select(AffectedProductExtraction.__table__)
        ).mappings().all()
        claims = connection.execute(
            select(AffectedProductClaim.__table__)
        ).mappings().all()
    return extractions, claims


def test_nvd_persists_claims_from_the_saved_revision_payload(
    inventory_engine, monkeypatch
):
    set_source_enabled(inventory_engine, "nvd", True)
    cve_id = "CVE-2026-20501"
    collector_payload = _nvd_payload(cve_id, [_cpe_match("saved-widget")])
    correlate = CorrelationService.correlate

    def mutate_collector_payload_after_revision_is_saved(
        self, connection, *, source_record_id, source_record_revision_id
    ):
        result = correlate(
            self,
            connection,
            source_record_id=source_record_id,
            source_record_revision_id=source_record_revision_id,
        )
        collector_payload["configurations"] = None
        return result

    monkeypatch.setattr(
        CorrelationService,
        "correlate",
        mutate_collector_payload_after_revision_is_saved,
    )
    result = _run_page(
        inventory_engine,
        "nvd",
        [RawSourceRecord(cve_id, collector_payload)],
    )

    assert result.status == "succeeded"
    extractions, claims = _affected_product_rows(inventory_engine)
    assert len(extractions) == len(claims) == 1
    assert claims[0]["product"] == "saved-widget"
    assert extractions[0]["source_record_revision_id"] == claims[0][
        "source_record_revision_id"
    ]
    with inventory_engine.connect() as connection:
        stored_payload = connection.execute(
            select(SourceRecordRevision.payload_json).where(
                SourceRecordRevision.id == claims[0]["source_record_revision_id"]
            )
        ).scalar_one()
    assert '"configurations":[{"operator":"OR"' in stored_payload
    assert "saved-widget" in stored_payload


def test_nginx_persists_claims_from_the_saved_revision_and_exact_cve_evidence(
    inventory_engine, monkeypatch
):
    set_source_enabled(inventory_engine, "nginx_security", True)
    cve_id = "CVE-2026-20601"
    collector_payload = _nginx_payload(
        cve_id,
        good=" 1.31.10+, 1.30.8+ ",
        vulnerable="1.21.4-1.31.9",
    )
    correlate = CorrelationService.correlate

    def mutate_collector_payload_after_revision_is_saved(
        self, connection, *, source_record_id, source_record_revision_id
    ):
        result = correlate(
            self,
            connection,
            source_record_id=source_record_id,
            source_record_revision_id=source_record_revision_id,
        )
        collector_payload["attributes"]["good"] = "tampered after save"
        return result

    monkeypatch.setattr(
        CorrelationService,
        "correlate",
        mutate_collector_payload_after_revision_is_saved,
    )
    result = _run_page(
        inventory_engine,
        "nginx_security",
        [RawSourceRecord(cve_id, collector_payload)],
    )

    assert result.status == "succeeded"
    extractions, claims = _affected_product_rows(inventory_engine)
    assert len(extractions) == 1
    assert extractions[0]["extractor_code"] == "nginx-affected-products"
    assert extractions[0]["extractor_version"] == "1"
    assert extractions[0]["status"] == "completed"
    assert extractions[0]["claims_count"] == 2
    assert [claim["source_locator"] for claim in claims] == [
        "/attributes/vulnerable",
        "/attributes/good",
    ]
    assert [claim["version_expression"] for claim in claims] == [
        "1.21.4-1.31.9",
        " 1.31.10+, 1.30.8+ ",
    ]
    assert all(claim["parser_status"] == "unsupported" for claim in claims)
    assert all(claim["vulnerable"] is None for claim in claims)
    assert len({claim["vulnerability_id"] for claim in claims}) == 1
    assert all(
        claim["source_record_id"] == extractions[0]["source_record_id"]
        and claim["source_record_revision_id"]
        == extractions[0]["source_record_revision_id"]
        and claim["extraction_id"] == extractions[0]["id"]
        for claim in claims
    )
    with inventory_engine.connect() as connection:
        evidence = connection.execute(
            select(VulnerabilitySourceRecord.__table__.c.vulnerability_id)
            .where(
                VulnerabilitySourceRecord.source_record_revision_id
                == extractions[0]["source_record_revision_id"]
            )
        ).scalar_one()
        stored_payload = connection.execute(
            select(SourceRecordRevision.payload_json).where(
                SourceRecordRevision.id
                == extractions[0]["source_record_revision_id"]
            )
        ).scalar_one()
    assert {claim["vulnerability_id"] for claim in claims} == {evidence}
    assert "tampered after save" not in stored_payload
    assert " 1.31.10+, 1.30.8+ " in stored_payload


def test_nginx_empty_extraction_persists_completed_zero_claim_marker(inventory_engine):
    set_source_enabled(inventory_engine, "nginx_security", True)
    cve_id = "CVE-2026-20602"

    result = _run_page(
        inventory_engine,
        "nginx_security",
        [RawSourceRecord(cve_id, _nginx_payload(cve_id))],
    )

    assert result.status == "succeeded"
    extractions, claims = _affected_product_rows(inventory_engine)
    assert len(extractions) == 1
    assert extractions[0]["status"] == "completed"
    assert extractions[0]["claims_count"] == 0
    assert claims == []


def test_nginx_reprocessing_reuses_extraction_and_claims(inventory_engine):
    set_source_enabled(inventory_engine, "nginx_security", True)
    cve_id = "CVE-2026-20603"
    record = RawSourceRecord(
        cve_id,
        _nginx_payload(cve_id, vulnerable="1.0 - 2.0"),
    )

    first = _run_page(inventory_engine, "nginx_security", [record])
    second = _run_page(inventory_engine, "nginx_security", [record])

    assert first.status == second.status == "succeeded"
    extractions, claims = _affected_product_rows(inventory_engine)
    assert len(extractions) == len(claims) == 1
    assert extractions[0]["claims_count"] == 1
    assert claims[0]["source_locator"] == "/attributes/vulnerable"


def test_nginx_extractor_error_rolls_back_page_and_uses_nginx_error_code(
    inventory_engine, monkeypatch
):
    set_source_enabled(inventory_engine, "nginx_security", True)
    monkeypatch.setattr(
        NginxAffectedProductExtractor,
        "extract",
        lambda self, payload: (_ for _ in ()).throw(
            NginxAffectedProductExtractionError(
                "nginx_attributes_not_object", "/attributes"
            )
        ),
    )
    cve_id = "CVE-2026-20604"

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "nginx_security",
            [RawSourceRecord(cve_id, _nginx_payload(cve_id, good="1.2+"))],
        )

    assert error.value.error_code == "NGINX_EXTRACTION_ERROR"
    assert _counts(inventory_engine, "nginx_security") == (0, 0, 0, 0, 0)
    assert _affected_product_rows(inventory_engine) == ([], [])
    source_id = _source_id(inventory_engine, "nginx_security")
    assert _latest_run(inventory_engine, source_id)[-1] == "NGINX_EXTRACTION_ERROR"
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one() is None


def test_nginx_persistence_domain_error_rolls_back_page_and_uses_nginx_error_code(
    inventory_engine, monkeypatch
):
    set_source_enabled(inventory_engine, "nginx_security", True)
    monkeypatch.setattr(
        AffectedProductPersistenceService,
        "persist",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AffectedProductExtractionConflictError("injected persistence conflict")
        ),
    )
    cve_id = "CVE-2026-20605"

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "nginx_security",
            [RawSourceRecord(cve_id, _nginx_payload(cve_id, good="1.2+"))],
        )

    assert error.value.error_code == "NGINX_EXTRACTION_ERROR"
    assert _counts(inventory_engine, "nginx_security") == (0, 0, 0, 0, 0)
    assert _affected_product_rows(inventory_engine) == ([], [])


def test_nginx_database_insert_error_remains_database_error(inventory_engine):
    set_source_enabled(inventory_engine, "nginx_security", True)
    with inventory_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER reject_nginx_affected_product_claim "
            "BEFORE INSERT ON affected_product_claim "
            "WHEN NEW.version_expression = 'force-fail' BEGIN "
            "SELECT RAISE(ABORT, 'injected NGINX claim insert failure'); END"
        )
    cve_id = "CVE-2026-20606"

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "nginx_security",
            [RawSourceRecord(cve_id, _nginx_payload(cve_id, good="force-fail"))],
        )

    assert error.value.error_code == "DATABASE_ERROR"
    assert _counts(inventory_engine, "nginx_security") == (0, 0, 0, 0, 0)
    assert _affected_product_rows(inventory_engine) == ([], [])


def test_cisa_kev_persists_claim_from_saved_revision_and_exact_cve_evidence(
    inventory_engine, monkeypatch
):
    set_source_enabled(inventory_engine, "cisa_kev", True)
    cve_id = "CVE-2026-20611"
    collector_payload = _cisa_kev_payload(
        cve_id,
        vendor=" Vendor with spacing ",
        product="Product from saved revision",
    )
    correlate = CorrelationService.correlate

    def mutate_collector_payload_after_revision_is_saved(
        self, connection, *, source_record_id, source_record_revision_id
    ):
        result = correlate(
            self,
            connection,
            source_record_id=source_record_id,
            source_record_revision_id=source_record_revision_id,
        )
        collector_payload["product"] = "tampered after save"
        return result

    monkeypatch.setattr(
        CorrelationService,
        "correlate",
        mutate_collector_payload_after_revision_is_saved,
    )
    result = _run_page(
        inventory_engine,
        "cisa_kev",
        [RawSourceRecord(cve_id, collector_payload)],
    )

    assert result.status == "succeeded"
    extractions, claims = _affected_product_rows(inventory_engine)
    assert len(extractions) == len(claims) == 1
    assert extractions[0]["extractor_code"] == "cisa-kev-affected-products"
    assert extractions[0]["extractor_version"] == "1"
    assert extractions[0]["status"] == "completed"
    assert extractions[0]["claims_count"] == 1
    claim = claims[0]
    assert claim["vendor"] == " Vendor with spacing "
    assert claim["product"] == "Product from saved revision"
    assert claim["parser_status"] == "parsed"
    assert claim["source_locator"] == "/product"
    assert claim["configuration_context"] == {"source": "cisa_kev"}
    assert claim["source_record_revision_id"] == extractions[0][
        "source_record_revision_id"
    ]
    assert claim["extraction_id"] == extractions[0]["id"]
    with inventory_engine.connect() as connection:
        evidence = connection.execute(
            select(VulnerabilitySourceRecord.__table__.c.vulnerability_id)
            .where(
                VulnerabilitySourceRecord.source_record_revision_id
                == claim["source_record_revision_id"]
            )
        ).scalar_one()
        stored_payload = connection.execute(
            select(SourceRecordRevision.payload_json).where(
                SourceRecordRevision.id == claim["source_record_revision_id"]
            )
        ).scalar_one()
    assert claim["vulnerability_id"] == evidence
    assert "Product from saved revision" in stored_payload
    assert "tampered after save" not in stored_payload


def test_cisa_kev_empty_extraction_persists_completed_zero_claim_marker(
    inventory_engine,
):
    set_source_enabled(inventory_engine, "cisa_kev", True)
    cve_id = "CVE-2026-20612"

    result = _run_page(
        inventory_engine,
        "cisa_kev",
        [RawSourceRecord(cve_id, _cisa_kev_payload(cve_id, vendor="", product=None))],
    )

    assert result.status == "succeeded"
    extractions, claims = _affected_product_rows(inventory_engine)
    assert len(extractions) == 1
    assert extractions[0]["status"] == "completed"
    assert extractions[0]["claims_count"] == 0
    assert claims == []


def test_cisa_kev_reprocessing_reuses_extraction_and_claim(inventory_engine):
    set_source_enabled(inventory_engine, "cisa_kev", True)
    cve_id = "CVE-2026-20613"
    record = RawSourceRecord(cve_id, _cisa_kev_payload(cve_id))

    first = _run_page(inventory_engine, "cisa_kev", [record])
    second = _run_page(inventory_engine, "cisa_kev", [record])

    assert first.status == second.status == "succeeded"
    extractions, claims = _affected_product_rows(inventory_engine)
    assert len(extractions) == len(claims) == 1
    assert extractions[0]["claims_count"] == 1


def test_cisa_kev_extractor_error_rolls_back_page_and_uses_cisa_error_code(
    inventory_engine, monkeypatch
):
    set_source_enabled(inventory_engine, "cisa_kev", True)
    monkeypatch.setattr(
        CisaKevAffectedProductExtractor,
        "extract",
        lambda self, payload: (_ for _ in ()).throw(
            CisaKevAffectedProductExtractionError("cisa_payload_not_object", "")
        ),
    )
    cve_id = "CVE-2026-20614"

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "cisa_kev",
            [RawSourceRecord(cve_id, _cisa_kev_payload(cve_id))],
        )

    assert error.value.error_code == "CISA_EXTRACTION_ERROR"
    assert _counts(inventory_engine, "cisa_kev") == (0, 0, 0, 0, 0)
    assert _affected_product_rows(inventory_engine) == ([], [])
    source_id = _source_id(inventory_engine, "cisa_kev")
    assert _latest_run(inventory_engine, source_id)[-1] == "CISA_EXTRACTION_ERROR"


def test_cisa_kev_persistence_error_rolls_back_page_and_uses_cisa_error_code(
    inventory_engine, monkeypatch
):
    set_source_enabled(inventory_engine, "cisa_kev", True)
    monkeypatch.setattr(
        AffectedProductPersistenceService,
        "persist",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AffectedProductExtractionConflictError("injected persistence conflict")
        ),
    )
    cve_id = "CVE-2026-20615"

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "cisa_kev",
            [RawSourceRecord(cve_id, _cisa_kev_payload(cve_id))],
        )

    assert error.value.error_code == "CISA_EXTRACTION_ERROR"
    assert _counts(inventory_engine, "cisa_kev") == (0, 0, 0, 0, 0)
    assert _affected_product_rows(inventory_engine) == ([], [])


def test_cisa_kev_database_insert_error_remains_database_error(inventory_engine):
    set_source_enabled(inventory_engine, "cisa_kev", True)
    with inventory_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER reject_cisa_affected_product_claim "
            "BEFORE INSERT ON affected_product_claim "
            "WHEN NEW.vendor = 'force-fail' BEGIN "
            "SELECT RAISE(ABORT, 'injected CISA claim insert failure'); END"
        )
    cve_id = "CVE-2026-20616"

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "cisa_kev",
            [
                RawSourceRecord(
                    cve_id,
                    _cisa_kev_payload(cve_id, vendor="force-fail"),
                )
            ],
        )

    assert error.value.error_code == "DATABASE_ERROR"
    assert _counts(inventory_engine, "cisa_kev") == (0, 0, 0, 0, 0)
    assert _affected_product_rows(inventory_engine) == ([], [])


@pytest.mark.parametrize(
    ("external_id", "payload"),
    [
        ("CVE-2026-20617", {"vendorProject": "Vendor", "product": "Product"}),
        (
            "CVE-2026-20618",
            _cisa_kev_payload("CVE-2026-20619"),
        ),
    ],
)
def test_cisa_kev_unconfirmed_or_mismatched_correlation_does_not_extract(
    inventory_engine, monkeypatch, external_id, payload
):
    set_source_enabled(inventory_engine, "cisa_kev", True)
    calls = []
    monkeypatch.setattr(
        CisaKevAffectedProductExtractor,
        "extract",
        lambda self, saved_payload: calls.append(saved_payload),
    )

    result = _run_page(
        inventory_engine,
        "cisa_kev",
        [RawSourceRecord(external_id, payload)],
    )

    assert result.status == "succeeded"
    assert calls == []
    assert _affected_product_rows(inventory_engine) == ([], [])


@pytest.mark.parametrize(
    "payload",
    [
        _nvd_payload("CVE-2026-20502", configurations_present=False),
        {"id": "CVE-2026-20502", "configurations": []},
    ],
)
def test_nvd_missing_or_empty_configurations_persists_completed_zero_claims(
    inventory_engine, caplog, payload
):
    set_source_enabled(inventory_engine, "nvd", True)
    caplog.set_level(logging.INFO, logger="security_agent.sync.engine")
    cve_id = payload["id"]

    result = _run_page(
        inventory_engine,
        "nvd",
        [RawSourceRecord(cve_id, payload)],
    )

    assert result.status == "succeeded"
    extractions, claims = _affected_product_rows(inventory_engine)
    assert len(extractions) == 1
    assert extractions[0]["status"] == "completed"
    assert extractions[0]["claims_count"] == 0
    assert claims == []
    diagnostic = next(
        record
        for record in caplog.records
        if "NVD CPE extraction diagnostic" in record.getMessage()
    )
    expected_code = (
        "configurations_empty" if "configurations" in payload else "configurations_missing"
    )
    assert f"diagnostic_code={expected_code}" in diagnostic.getMessage()
    assert diagnostic.levelno == logging.INFO


def test_nvd_retains_incomplete_and_unsupported_claims_and_aggregates_diagnostics(
    inventory_engine, caplog
):
    set_source_enabled(inventory_engine, "nvd", True)
    caplog.set_level(logging.INFO, logger="security_agent.sync.engine")
    cve_id = "CVE-2026-20503"
    incomplete_match = _cpe_match("incomplete-widget")
    del incomplete_match["vulnerable"]
    unsupported_match = _cpe_match("unsupported-widget", futureField="value")
    payload = _nvd_payload(cve_id, [None, [], incomplete_match, unsupported_match])

    _run_page(inventory_engine, "nvd", [RawSourceRecord(cve_id, payload)])

    extractions, claims = _affected_product_rows(inventory_engine)
    assert extractions[0]["claims_count"] == 2
    assert [claim["parser_status"] for claim in claims] == [
        "incomplete",
        "unsupported",
    ]
    diagnostic_messages = [
        record.getMessage()
        for record in caplog.records
        if "NVD CPE extraction diagnostic" in record.getMessage()
    ]
    malformed_item_message = next(
        message
        for message in diagnostic_messages
        if "diagnostic_code=cpe_match_item_not_object" in message
    )
    assert "count=2" in malformed_item_message
    assert "/cpeMatch/0" in malformed_item_message
    assert "/cpeMatch/1" in malformed_item_message
    assert "CVE-2026-20503" not in malformed_item_message
    assert "futureField" not in malformed_item_message
    issue_records = [
        record
        for record in caplog.records
        if "NVD CPE extraction diagnostic" in record.getMessage()
        and "diagnostic_code=cpe_match_item_not_object" not in record.getMessage()
    ]
    assert issue_records
    assert all(record.levelno == logging.WARNING for record in issue_records)


def test_nvd_extraction_diagnostic_logging_failure_does_not_undo_committed_page(
    inventory_engine, monkeypatch
):
    import security_agent.sync.engine as sync_engine

    set_source_enabled(inventory_engine, "nvd", True)
    monkeypatch.setattr(
        sync_engine.logger,
        "log",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            RuntimeError("injected diagnostic logger failure")
        ),
    )
    cve_id = "CVE-2026-20504"

    result = _run_page(
        inventory_engine,
        "nvd",
        [
            RawSourceRecord(
                cve_id,
                _nvd_payload(cve_id, configurations_present=False),
            )
        ],
    )

    assert result.status == "succeeded"
    extractions, claims = _affected_product_rows(inventory_engine)
    assert len(extractions) == 1
    assert extractions[0]["claims_count"] == 0
    assert claims == []


def test_nvd_structural_extraction_error_rolls_back_page_and_diagnostics(
    inventory_engine, caplog
):
    set_source_enabled(inventory_engine, "nvd", True)
    caplog.set_level(logging.WARNING, logger="security_agent.sync.engine")
    good_id = "CVE-2026-20505"
    malformed_id = "CVE-2026-20506"

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "nvd",
            [
                RawSourceRecord(
                    good_id,
                    _nvd_payload(good_id, [_cpe_match(vulnerable=False)]),
                ),
                RawSourceRecord(
                    malformed_id,
                    {"id": malformed_id, "configurations": None},
                ),
            ],
        )

    assert error.value.error_code == "NVD_EXTRACTION_ERROR"
    assert _counts(inventory_engine, "nvd") == (0, 0, 0, 0, 0)
    assert _affected_product_rows(inventory_engine) == ([], [])
    source_id = _source_id(inventory_engine, "nvd")
    assert _latest_run(inventory_engine, source_id) == (
        "failed",
        0,
        0,
        0,
        0,
        "NVD_EXTRACTION_ERROR",
    )
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one() is None
    assert not any(
        "NVD CPE extraction diagnostic" in record.getMessage()
        for record in caplog.records
    )


def test_nvd_claim_insert_failure_rolls_back_page_and_checkpoint(inventory_engine):
    set_source_enabled(inventory_engine, "nvd", True)
    with inventory_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER reject_affected_product_claim "
            "BEFORE INSERT ON affected_product_claim WHEN NEW.product = 'force-fail' "
            "BEGIN SELECT RAISE(ABORT, 'injected affected-product insert failure'); END"
        )
    first_id = "CVE-2026-20507"
    second_id = "CVE-2026-20508"

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "nvd",
            [
                RawSourceRecord(first_id, _nvd_payload(first_id, [_cpe_match()])),
                RawSourceRecord(
                    second_id,
                    _nvd_payload(second_id, [_cpe_match("force-fail")]),
                ),
            ],
        )

    assert error.value.error_code == "DATABASE_ERROR"
    assert _counts(inventory_engine, "nvd") == (0, 0, 0, 0, 0)
    assert _affected_product_rows(inventory_engine) == ([], [])
    source_id = _source_id(inventory_engine, "nvd")
    assert _latest_run(inventory_engine, source_id) == (
        "failed",
        0,
        0,
        0,
        0,
        "DATABASE_ERROR",
    )
    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceSyncState.cursor).where(SourceSyncState.source_id == source_id)
        ).scalar_one() is None


@pytest.mark.parametrize(
    ("external_id", "payload_id"),
    [
        ("CVE-2026-20509", ["CVE-2026-20509", "CVE-2026-20510"]),
        ("CVE-2026-20511", "CVE-2026-20512"),
    ],
)
def test_nvd_identifier_count_or_external_id_mismatch_rolls_back_page(
    inventory_engine, external_id, payload_id
):
    set_source_enabled(inventory_engine, "nvd", True)
    payload = _nvd_payload(payload_id, [_cpe_match()])

    with pytest.raises(SyncExecutionError) as error:
        _run_page(
            inventory_engine,
            "nvd",
            [RawSourceRecord(external_id, payload)],
        )

    assert error.value.error_code == "NVD_EXTRACTION_ERROR"
    assert _counts(inventory_engine, "nvd") == (0, 0, 0, 0, 0)
    assert _affected_product_rows(inventory_engine) == ([], [])


def test_unresolved_nvd_correlation_keeps_skip_behavior_without_extraction(
    inventory_engine, monkeypatch
):
    set_source_enabled(inventory_engine, "nvd", True)
    calls = []
    monkeypatch.setattr(
        NvdCpeExtractor,
        "extract",
        lambda self, payload: calls.append("extract"),
    )
    monkeypatch.setattr(
        AffectedProductPersistenceService,
        "persist",
        lambda self, *args, **kwargs: calls.append("persist"),
    )

    result = _run_page(
        inventory_engine,
        "nvd",
        [RawSourceRecord("nvd-invalid-id", {"id": "not-a-cve"})],
    )

    assert result.status == "succeeded"
    assert calls == []
    assert _affected_product_rows(inventory_engine) == ([], [])


@pytest.mark.parametrize(
    ("source_code", "external_id", "payload"),
    [
        (
            "cisa_kev",
            "CVE-2026-20513",
            {"cveID": "invalid-cve-id"},
        ),
        (
            "nginx_security",
            "CORE:CORE-20514",
            {"attributes": {"core": "CORE-20514"}},
        ),
    ],
)
def test_unresolved_cisa_and_nginx_core_only_never_extract_products(
    inventory_engine, monkeypatch, source_code, external_id, payload
):
    set_source_enabled(inventory_engine, source_code, True)
    calls = []
    monkeypatch.setattr(
        NvdCpeExtractor,
        "extract",
        lambda self, payload: calls.append("extract"),
    )
    monkeypatch.setattr(
        NginxAffectedProductExtractor,
        "extract",
        lambda self, payload: calls.append("nginx_extract"),
    )
    monkeypatch.setattr(
        AffectedProductPersistenceService,
        "persist",
        lambda self, *args, **kwargs: calls.append("persist"),
    )

    result = _run_page(
        inventory_engine,
        source_code,
        [RawSourceRecord(external_id, payload)],
    )

    assert result.status == "succeeded"
    assert calls == []
    assert _affected_product_rows(inventory_engine) == ([], [])


def test_reprocessing_nvd_revision_reuses_extraction_and_claim(inventory_engine):
    set_source_enabled(inventory_engine, "nvd", True)
    cve_id = "CVE-2026-20515"
    record = RawSourceRecord(cve_id, _nvd_payload(cve_id, [_cpe_match()]))

    first = _run_page(inventory_engine, "nvd", [record])
    second = _run_page(inventory_engine, "nvd", [record])

    assert first.status == second.status == "succeeded"
    extractions, claims = _affected_product_rows(inventory_engine)
    assert len(extractions) == len(claims) == 1
    assert extractions[0]["claims_count"] == 1
    assert claims[0]["product"] == "widget"
