"""Page persistence primitives for the source synchronization engine."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import json
import logging
import re
from typing import Callable

from sqlalchemy import select, update
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import SQLAlchemyError

from security_agent.collectors.context import SyncContext
from security_agent.collectors.contracts import Collector, CollectorPage, RawSourceRecord
from security_agent.collectors.errors import (
    CollectorCursorError,
    CollectorNetworkError,
    CollectorParsingError,
    CollectorRateLimitError,
    CollectorResponseError,
    CollectorTimeoutError,
)
from security_agent.sources.models import (
    Source,
    SourceRecordRevision,
    SourceRun,
    SourceSyncState,
    SyncPageError,
)
from security_agent.sources.record_store import (
    SaveRevisionResult,
    SourceRecordValidationError,
    save_record_revision,
)
from security_agent.sync.errors import (
    SYNC_EXECUTION_ERROR_CODES,
    SyncConfigurationError,
    SyncExecutionError,
    SyncLeaseLostError,
    SyncNeedsReviewError,
    RecordValidationDiagnostic,
    SyncStaleDecisionError,
    SyncStateConsistencyError,
)
from security_agent.sync.clock import Clock
from security_agent.sync.models import SyncResult
from security_agent.sync.policy import SyncPolicy
from security_agent.sync.scheduler_models import ScheduleAction, ScheduleDecision
from security_agent.sync.page_errors import (
    is_qualifying_page_error_code,
    make_page_error_key,
    page_retry_due_at,
)
from security_agent.sync.session_state import (
    ActiveSyncSession,
    SyncSessionFormatError,
    deserialize_active_sync_session,
    serialize_active_sync_session,
)
from security_agent.sync.sleeper import Sleeper, SystemSleeper
from security_agent.sync.lease import (
    LEASE_DURATION,
    _begin_immediate,
    _format_utc_timestamp,
    _start_source_run,
    _verify_lease,
)
from security_agent.vulnerability.correlation import (
    CorrelationIntegrityError,
    CorrelationResult,
    CorrelationService,
)
from security_agent.vulnerability.affected_product_persistence import (
    AffectedProductPersistenceError,
    AffectedProductPersistenceService,
)
from security_agent.vulnerability.cisa_kev_affected_products import (
    CisaKevAffectedProductExtractionError,
    CisaKevAffectedProductExtractor,
)
from security_agent.vulnerability.nvd_cpe import NvdCpeExtractionError, NvdCpeExtractor
from security_agent.vulnerability.nginx_affected_products import (
    NginxAffectedProductExtractionError,
    NginxAffectedProductExtractor,
)
from security_agent.vulnerability.ubuntu_oval_affected_products import (
    UbuntuOvalAffectedProductExtractionError,
    UbuntuOvalAffectedProductExtractor,
)
from security_agent.vulnerability.resolver import ResolutionStatus


@dataclass(frozen=True)
class _PagePersistenceResult:
    records_received: int
    records_processed: int
    records_created: int
    records_updated: int
    source_enabled: bool
    run_finished: bool
    terminal_finalized: bool = False
    session: ActiveSyncSession | None = None
    window_advanced: bool = False
    phase_advanced: bool = False
    vulnerability_ids: tuple[int, ...] = ()


_COLLECTOR_ERROR_CODES = (
    (CollectorNetworkError, "COLLECTOR_NETWORK_ERROR"),
    (CollectorTimeoutError, "COLLECTOR_TIMEOUT_ERROR"),
    (CollectorRateLimitError, "COLLECTOR_RATE_LIMIT_ERROR"),
    (CollectorResponseError, "COLLECTOR_RESPONSE_ERROR"),
    (CollectorParsingError, "COLLECTOR_PARSING_ERROR"),
    (CollectorCursorError, "COLLECTOR_CURSOR_ERROR"),
)
_NVD_CVE_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
_NVD_CPE_EXTRACTOR_CODE = "nvd-cpe"
_NVD_CPE_EXTRACTOR_VERSION = "1"
_NGINX_AFFECTED_PRODUCT_EXTRACTOR_CODE = "nginx-affected-products"
_NGINX_AFFECTED_PRODUCT_EXTRACTOR_VERSION = "1"
_CISA_KEV_AFFECTED_PRODUCT_EXTRACTOR_CODE = "cisa-kev-affected-products"
_CISA_KEV_AFFECTED_PRODUCT_EXTRACTOR_VERSION = "1"
_UBUNTU_OVAL_AFFECTED_PRODUCT_EXTRACTOR_CODE = "ubuntu-oval-affected-products"
_UBUNTU_OVAL_AFFECTED_PRODUCT_EXTRACTOR_VERSION = "1"
# Only scheduled Ubuntu OVAL sessions record page-error retry state; other
# sources keep their existing behavior (see docs/SYNC_ENGINE.md §8).
_PAGE_ERROR_RECORDING_SOURCE_CODE = "ubuntu_oval_cve_resolute"
logger = logging.getLogger(__name__)


def _persist_page(
    engine: Engine,
    *,
    source_id: int,
    source_run_id: int,
    source_code: str,
    page: CollectorPage,
    requested_cursor: str | None = None,
    retry_page: ScheduleDecision | None = None,
    expected_session: ActiveSyncSession | None = None,
    policy: SyncPolicy | None = None,
    clock: Clock | None = None,
) -> _PagePersistenceResult:
    """Persist one validated page, its checkpoint, counters, and lease atomically."""
    _validate_persistence_arguments(source_id, source_run_id, source_code)
    _validate_collector_page(page, source_code, source_run_id)
    serialized_records = _serialize_records(
        page.records,
        source_code,
        source_run_id,
        phase=expected_session.phase if expected_session is not None else None,
        window_index=(
            expected_session.window_index if expected_session is not None else None
        ),
    )
    next_cursor = page.next_cursor if page.has_more else None

    run = SourceRun.__table__
    state = SourceSyncState.__table__
    source = Source.__table__
    records_received = len(page.records)
    records_processed = 0
    records_created = 0
    records_updated = 0
    correlation_skips: list[tuple[str, tuple[str, ...], int, int]] = []
    extraction_diagnostics: list[tuple[int, int, str, str]] = []
    vulnerability_ids: set[int] = set()
    correlation_service = CorrelationService()
    nvd_cpe_extractor = NvdCpeExtractor() if source_code == "nvd" else None
    nginx_affected_product_extractor = (
        NginxAffectedProductExtractor() if source_code == "nginx_security" else None
    )
    cisa_kev_affected_product_extractor = (
        CisaKevAffectedProductExtractor() if source_code == "cisa_kev" else None
    )
    ubuntu_oval_affected_product_extractor = (
        UbuntuOvalAffectedProductExtractor()
        if source_code == "ubuntu_oval_cve_resolute"
        else None
    )
    affected_product_persistence = (
        AffectedProductPersistenceService()
        if source_code
        in {"nvd", "nginx_security", "cisa_kev", "ubuntu_oval_cve_resolute"}
        else None
    )
    source_enabled = True
    run_finished = False
    terminal_finalized = False
    saved_session = None
    next_session = None
    window_advanced = False
    phase_advanced = False

    try:
        with _begin_immediate(engine) as connection:
            _verify_lease(
                connection,
                source_id=source_id,
                source_run_id=source_run_id,
            )

            state_row = connection.execute(
                select(state.c.status, state.c.cursor, state.c.active_sync_session).where(
                    state.c.source_id == source_id
                )
            ).mappings().one_or_none()
            if state_row is None or state_row["status"] != "running":
                raise SyncStateConsistencyError(
                    "The current lease requires a running SourceSyncState."
                )

            if expected_session is not None:
                if retry_page is None and state_row["cursor"] != requested_cursor:
                    raise SyncStateConsistencyError(
                        "Saved cursor changed after scheduled Fetch."
                    )
                try:
                    saved_session = deserialize_active_sync_session(
                        state_row["active_sync_session"]
                    )
                except SyncSessionFormatError as error:
                    raise SyncStateConsistencyError(
                        "ActiveSyncSession changed or became invalid after Fetch."
                    ) from error
                if saved_session != expected_session:
                    raise SyncStateConsistencyError(
                        "ActiveSyncSession changed after scheduled Fetch."
                    )

            retry_identity = None
            if retry_page is not None:
                if state_row["cursor"] != requested_cursor:
                    raise SyncStaleDecisionError(
                        "Cursor changed after the RETRY_PAGE Fetch."
                    )
                try:
                    session = saved_session or deserialize_active_sync_session(
                        state_row["active_sync_session"]
                    )
                except SyncSessionFormatError as error:
                    raise SyncStateConsistencyError(
                        "ActiveSyncSession changed or became invalid during retry."
                    ) from error
                if session.session_id != retry_page.session_id:
                    raise SyncStaleDecisionError(
                        "Active session changed before retry page persistence."
                    )
                expected_key = make_page_error_key(
                    session.session_id,
                    session.phase,
                    session.window_index,
                    requested_cursor,
                )
                if expected_key != retry_page.page_error_key:
                    raise SyncStaleDecisionError(
                        "Fetched cursor fingerprint does not match RETRY_PAGE."
                    )
                retry_identity = (
                    retry_page.page_error_key,
                    session.session_id,
                    session.phase,
                    session.window_index,
                )
                matching_error = connection.execute(
                    select(SyncPageError.id)
                    .where(SyncPageError.source_id == source_id)
                    .where(SyncPageError.page_error_key == retry_identity[0])
                    .where(SyncPageError.session_id == retry_identity[1])
                    .where(SyncPageError.phase == retry_identity[2])
                    .where(SyncPageError.window_index == retry_identity[3])
                ).scalar_one_or_none()
                if matching_error is None:
                    raise SyncStaleDecisionError(
                        "RETRY_PAGE error changed before persistence."
                    )

            source_row = connection.execute(
                select(source.c.code, source.c.enabled).where(source.c.id == source_id)
            ).one_or_none()
            if source_row is None:
                raise SyncStateConsistencyError("Source for the active run is missing.")
            if source_row.code != source_code:
                raise SyncConfigurationError(
                    "source_code does not match the requested source_id."
                )
            source_enabled = bool(source_row.enabled)

            run_row = connection.execute(
                select(run.c.id)
                .where(run.c.id == source_run_id)
                .where(run.c.source_id == source_id)
                .where(run.c.status == "running")
            ).scalar_one_or_none()
            if run_row is None:
                raise SyncLeaseLostError(
                    "SourceRun is no longer running or belongs to another source."
                )

            for record, payload_json in zip(page.records, serialized_records):
                try:
                    result: SaveRevisionResult = save_record_revision(
                        connection,
                        source_id=source_id,
                        source_run_id=source_run_id,
                        external_record_id=record.external_record_id,
                        payload_json=payload_json,
                        source_published_at=record.source_published_at,
                        source_updated_at=record.source_updated_at,
                        source_url=record.source_url,
                    )
                except SourceRecordValidationError as error:
                    diagnostic = _record_validation_diagnostic(
                        source_code,
                        record,
                        error.category,
                        len(payload_json),
                        expected_session,
                    )
                    raise SyncExecutionError(
                        source_code,
                        source_run_id,
                        "SOURCE_RECORD_INVALID",
                        diagnostic_context=diagnostic,
                    ) from error
                correlation_result = correlation_service.correlate(
                    connection,
                    source_record_id=result.source_record_id,
                    source_record_revision_id=result.revision_id,
                )
                vulnerability_ids.update(
                    identifier.vulnerability_id
                    for identifier in correlation_result.identifiers_processed
                )
                resolution = correlation_result.resolution
                if resolution.status in {
                    ResolutionStatus.INVALID_IDENTIFIER,
                    ResolutionStatus.UNSUPPORTED_SOURCE,
                }:
                    correlation_skips.append(
                        (
                            resolution.status.value,
                            resolution.issues or (resolution.status.value,),
                            result.source_record_id,
                            result.revision_id,
                        )
                    )
                if (
                    source_code
                    in {
                        "nvd",
                        "nginx_security",
                        "cisa_kev",
                        "ubuntu_oval_cve_resolute",
                    }
                    and resolution.status is ResolutionStatus.RESOLVED
                ):
                    if source_code == "nvd":
                        vulnerability_id = _nvd_vulnerability_id(
                            correlation_result,
                            external_record_id=record.external_record_id,
                            source_code=source_code,
                            source_run_id=source_run_id,
                        )
                        extractor = nvd_cpe_extractor
                        extractor_code = _NVD_CPE_EXTRACTOR_CODE
                        extractor_version = _NVD_CPE_EXTRACTOR_VERSION
                        extraction_error_code = "NVD_EXTRACTION_ERROR"
                    elif source_code == "nginx_security":
                        vulnerability_id = _single_matching_cve_vulnerability_id(
                            correlation_result,
                            external_record_id=record.external_record_id,
                        )
                        extractor = nginx_affected_product_extractor
                        extractor_code = _NGINX_AFFECTED_PRODUCT_EXTRACTOR_CODE
                        extractor_version = _NGINX_AFFECTED_PRODUCT_EXTRACTOR_VERSION
                        extraction_error_code = "NGINX_EXTRACTION_ERROR"
                    elif source_code == "cisa_kev":
                        vulnerability_id = _single_matching_cve_vulnerability_id(
                            correlation_result,
                            external_record_id=record.external_record_id,
                        )
                        extractor = cisa_kev_affected_product_extractor
                        extractor_code = _CISA_KEV_AFFECTED_PRODUCT_EXTRACTOR_CODE
                        extractor_version = _CISA_KEV_AFFECTED_PRODUCT_EXTRACTOR_VERSION
                        extraction_error_code = "CISA_EXTRACTION_ERROR"
                    else:
                        vulnerability_id = _single_resolved_cve_vulnerability_id(
                            correlation_result
                        )
                        extractor = ubuntu_oval_affected_product_extractor
                        extractor_code = _UBUNTU_OVAL_AFFECTED_PRODUCT_EXTRACTOR_CODE
                        extractor_version = _UBUNTU_OVAL_AFFECTED_PRODUCT_EXTRACTOR_VERSION
                        extraction_error_code = "UBUNTU_OVAL_EXTRACTION_ERROR"

                    # A resolved but non-singular or mismatched NGINX identifier is
                    # correlation evidence only; never attach claims to it.
                    if vulnerability_id is not None:
                        if extractor is None or affected_product_persistence is None:
                            raise SyncStateConsistencyError(
                                "Affected-product extraction services are not initialized."
                            )
                        try:
                            saved_payload = _load_saved_revision_payload(
                                connection,
                                source_record_id=result.source_record_id,
                                source_record_revision_id=result.revision_id,
                            )
                            extraction_result = extractor.extract(saved_payload)
                        except (
                            NvdCpeExtractionError,
                            NginxAffectedProductExtractionError,
                            CisaKevAffectedProductExtractionError,
                            UbuntuOvalAffectedProductExtractionError,
                            _SavedRevisionPayloadError,
                        ) as error:
                            raise SyncExecutionError(
                                source_code, source_run_id, extraction_error_code
                            ) from error

                        extraction_diagnostics.extend(
                            (
                                result.source_record_id,
                                result.revision_id,
                                diagnostic.code,
                                diagnostic.source_locator,
                            )
                            for diagnostic in extraction_result.diagnostics
                        )
                        try:
                            affected_product_persistence.persist(
                                connection,
                                source_record_id=result.source_record_id,
                                source_record_revision_id=result.revision_id,
                                vulnerability_id=vulnerability_id,
                                extractor_code=extractor_code,
                                extractor_version=extractor_version,
                                claims=extraction_result.claims,
                            )
                        except AffectedProductPersistenceError as error:
                            raise SyncExecutionError(
                                source_code, source_run_id, extraction_error_code
                            ) from error
                records_processed += 1
                if result.identity_created:
                    records_created += 1
                elif result.revision_created:
                    records_updated += 1

            updated_run = connection.execute(
                update(run)
                .where(run.c.id == source_run_id)
                .where(run.c.source_id == source_id)
                .where(run.c.status == "running")
                .values(
                    records_received=run.c.records_received + records_received,
                    records_processed=run.c.records_processed + records_processed,
                    records_created=run.c.records_created + records_created,
                    records_updated=run.c.records_updated + records_updated,
                )
            )
            if updated_run.rowcount != 1:
                raise SyncLeaseLostError("SourceRun changed before page counters were saved.")

            now = datetime.now(timezone.utc)
            now_text = _format_utc_timestamp(now)
            snapshot_terminal = (
                expected_session is not None
                and expected_session.mode == "full_snapshot"
                and expected_session.phase == "full_snapshot"
                and not page.has_more
            )
            phase_terminal = (
                expected_session is not None
                and not page.has_more
                and (
                    snapshot_terminal
                    or expected_session.window_end
                    == _phase_upper_bound(expected_session)
                )
            )
            terminal_initial = (
                phase_terminal
                and expected_session.mode == "initial"
                and expected_session.phase == "initial_catchup"
            )
            terminal_incremental = (
                phase_terminal
                and expected_session.mode == "incremental"
                and expected_session.phase == "incremental"
            )
            terminal_reconciliation = (
                phase_terminal
                and expected_session.mode == "reconciliation"
                and expected_session.phase == "reconciliation"
            )
            terminal_session = (
                terminal_initial
                or terminal_incremental
                or terminal_reconciliation
                or snapshot_terminal
            )
            finalized_at_text = None
            if terminal_session and source_enabled:
                if clock is None or not callable(getattr(clock, "now", None)):
                    raise SyncConfigurationError(
                        "Terminal session finalization requires Clock."
                    )
                try:
                    finalized_at = clock.now()
                    if (
                        not isinstance(finalized_at, datetime)
                        or finalized_at.tzinfo is None
                        or finalized_at.utcoffset() is None
                    ):
                        raise ValueError("Clock.now() must return aware time.")
                    finalized_at_text = _format_utc_timestamp(finalized_at)
                except Exception as error:
                    raise SyncStateConsistencyError(
                        "Clock.now() returned an invalid finalization timestamp."
                    ) from error
            persisted_cursor = next_cursor
            session_payload = None
            if terminal_session and source_enabled:
                if finalized_at_text is None:
                    raise SyncStateConsistencyError(
                        "Terminal finalization timestamp is missing."
                    )
                completed_run = connection.execute(
                    update(run)
                    .where(run.c.id == source_run_id)
                    .where(run.c.source_id == source_id)
                    .where(run.c.status == "running")
                    .values(
                        status="succeeded",
                        finished_at=finalized_at_text,
                        error_code=None,
                    )
                )
                if completed_run.rowcount != 1:
                    raise SyncLeaseLostError(
                        "SourceRun changed before terminal finalization."
                    )
                completed_state_values = {
                    "status": "succeeded",
                    "last_success_at": finalized_at_text,
                    "active_sync_session": None,
                    "cursor": None,
                    "consecutive_failures": 0,
                    "last_error_code": None,
                    "active_run_id": None,
                    "lease_expires_at": None,
                    "updated_at": finalized_at_text,
                }
                if terminal_initial:
                    completed_state_values.update(
                        data_watermark=_format_utc_timestamp(
                            expected_session.catchup_upper_bound
                        ),
                        last_initial_completed_at=finalized_at_text,
                    )
                elif terminal_incremental:
                    completed_state_values.update(
                        data_watermark=_format_utc_timestamp(
                            expected_session.target_watermark
                        ),
                        last_incremental_completed_at=finalized_at_text,
                    )
                elif terminal_reconciliation:
                    completed_state_values.update(
                        last_reconciliation_completed_at=finalized_at_text,
                        last_reconciliation_upper_bound=_format_utc_timestamp(
                            expected_session.reconciliation_upper_bound
                        ),
                    )
                completed_state = connection.execute(
                    update(state)
                    .where(state.c.source_id == source_id)
                    .where(state.c.status == "running")
                    .where(state.c.active_run_id == source_run_id)
                    .values(**completed_state_values)
                )
                if completed_state.rowcount != 1:
                    raise SyncLeaseLostError(
                        "SourceSyncState changed before terminal finalization."
                    )
                terminal_finalized = True
            elif expected_session is not None and not page.has_more:
                phase_upper_bound = _phase_upper_bound(expected_session)
                if (
                    expected_session.phase == "initial_history"
                    and expected_session.window_end == phase_upper_bound
                ):
                    if policy is None or clock is None:
                        raise SyncConfigurationError(
                            "Initial Catch-up handoff requires SyncPolicy and Clock."
                        )
                    catchup_upper_bound = _catchup_upper_bound(
                        clock.now(), expected_session.created_at
                    )
                    catchup_start = expected_session.created_at
                    catchup_window_end = min(
                        catchup_start
                        + timedelta(days=policy.window.max_window_days),
                        catchup_upper_bound,
                    )
                    next_session = replace(
                        expected_session,
                        phase="initial_catchup",
                        window_index=0,
                        window_start=catchup_start,
                        window_end=catchup_window_end,
                        catchup_start=catchup_start,
                        catchup_upper_bound=catchup_upper_bound,
                    )
                    session_payload = serialize_active_sync_session(next_session)
                    persisted_cursor = None
                    phase_advanced = True
                elif expected_session.window_end < phase_upper_bound:
                    width = expected_session.window_end - expected_session.window_start
                    next_start = expected_session.window_end
                    next_end = min(next_start + width, phase_upper_bound)
                    next_session = replace(
                        expected_session,
                        window_index=expected_session.window_index + 1,
                        window_start=next_start,
                        window_end=next_end,
                    )
                    session_payload = serialize_active_sync_session(next_session)
                    persisted_cursor = None
                    window_advanced = True
                else:
                    # Preserve the final request cursor until its mode is finalized.
                    persisted_cursor = requested_cursor
            if terminal_finalized:
                updated_state = None
            elif source_enabled:
                updated_state = connection.execute(
                    update(state)
                    .where(state.c.source_id == source_id)
                    .where(state.c.status == "running")
                    .where(state.c.active_run_id == source_run_id)
                    .values(
                        cursor=persisted_cursor,
                        **({"active_sync_session": session_payload} if session_payload else {}),
                        lease_expires_at=_format_utc_timestamp(now + LEASE_DURATION),
                        updated_at=now_text,
                    )
                )
            else:
                updated_run = connection.execute(
                    update(run)
                    .where(run.c.id == source_run_id)
                    .where(run.c.source_id == source_id)
                    .where(run.c.status == "running")
                    .values(
                        status="failed",
                        finished_at=now_text,
                        error_code="SOURCE_DISABLED",
                    )
                )
                if updated_run.rowcount != 1:
                    raise SyncLeaseLostError(
                        "SourceRun changed before SOURCE_DISABLED finalization."
                    )
                updated_state = connection.execute(
                    update(state)
                    .where(state.c.source_id == source_id)
                    .where(state.c.status == "running")
                    .where(state.c.active_run_id == source_run_id)
                    .values(
                        status="failed",
                        cursor=persisted_cursor,
                        **({"active_sync_session": session_payload} if session_payload else {}),
                        last_error_code="SOURCE_DISABLED",
                        active_run_id=None,
                        lease_expires_at=None,
                        updated_at=now_text,
                    )
                )
                run_finished = True

            if updated_state is not None and updated_state.rowcount != 1:
                raise SyncLeaseLostError(
                    "SourceSyncState changed before page checkpoint was saved."
                )
            if retry_identity is not None:
                deleted_error = connection.execute(
                    SyncPageError.__table__.delete()
                    .where(SyncPageError.source_id == source_id)
                    .where(SyncPageError.page_error_key == retry_identity[0])
                    .where(SyncPageError.session_id == retry_identity[1])
                    .where(SyncPageError.phase == retry_identity[2])
                    .where(SyncPageError.window_index == retry_identity[3])
                )
                if deleted_error.rowcount != 1:
                    raise SyncStaleDecisionError(
                        "RETRY_PAGE error changed during page persistence."
                    )
    except SourceRecordValidationError as error:
        raise SyncExecutionError(
            source_code,
            source_run_id,
            "SOURCE_RECORD_INVALID",
            diagnostic_context=_record_validation_diagnostic(
                source_code,
                None,
                error.category,
                None,
                expected_session,
            ),
        ) from error
    except CorrelationIntegrityError as error:
        raise SyncExecutionError(source_code, source_run_id, "DATABASE_ERROR") from error
    except SQLAlchemyError as error:
        raise SyncExecutionError(source_code, source_run_id, "DATABASE_ERROR") from error

    _log_correlation_skips(source_code, correlation_skips)
    _log_extraction_diagnostics(source_code, extraction_diagnostics)

    return _PagePersistenceResult(
        records_received=records_received,
        records_processed=records_processed,
        records_created=records_created,
        records_updated=records_updated,
        source_enabled=source_enabled,
        run_finished=run_finished,
        terminal_finalized=terminal_finalized,
        session=next_session,
        window_advanced=window_advanced,
        phase_advanced=phase_advanced,
        vulnerability_ids=tuple(sorted(vulnerability_ids)),
    )


def _log_correlation_skips(
    source_code: str,
    skips: list[tuple[str, tuple[str, ...], int, int]],
) -> None:
    """Log aggregated non-fatal outcomes after the page transaction commits."""
    grouped: dict[tuple[str, tuple[str, ...]], list[tuple[int, int]]] = {}
    for status, reason_codes, source_record_id, revision_id in skips:
        grouped.setdefault((status, reason_codes), []).append(
            (source_record_id, revision_id)
        )

    for (status, reason_codes), evidence_ids in grouped.items():
        try:
            logger.warning(
                "Vulnerability correlation skipped source_code=%s status=%s "
                "reason_codes=%s count=%d source_record_ids=%s revision_ids=%s",
                source_code,
                status,
                reason_codes,
                len(evidence_ids),
                tuple(source_record_id for source_record_id, _ in evidence_ids),
                tuple(revision_id for _, revision_id in evidence_ids),
            )
        except Exception:
            # A logging handler failure must not undo a committed page.
            continue


def _log_extraction_diagnostics(
    source_code: str,
    diagnostics: list[tuple[int, int, str, str]],
) -> None:
    """Log safe, aggregated extractor diagnostics after the page commits."""
    grouped: dict[str, list[tuple[int, int, str]]] = {}
    for source_record_id, revision_id, code, locator in diagnostics:
        grouped.setdefault(code, []).append((source_record_id, revision_id, locator))

    for code, evidence in grouped.items():
        try:
            level = (
                logging.INFO
                if code in {"configurations_missing", "configurations_empty"}
                else logging.WARNING
            )
            label = (
                "NVD CPE"
                if source_code == "nvd"
                else "NGINX affected product"
                if source_code == "nginx_security"
                else "CISA KEV affected product"
                if source_code == "cisa_kev"
                else "Ubuntu OVAL affected product"
                if source_code == "ubuntu_oval_cve_resolute"
                else "Affected product"
            )
            logger.log(
                level,
                "%s extraction diagnostic source_code=%s diagnostic_code=%s "
                "count=%d evidence=%s",
                label,
                source_code,
                code,
                len(evidence),
                tuple(
                    {
                        "source_record_id": source_record_id,
                        "revision_id": revision_id,
                        "locator": locator or None,
                    }
                    for source_record_id, revision_id, locator in evidence
                ),
            )
        except Exception:
            # Logging is best-effort and must not undo an already committed page.
            continue


def _nvd_vulnerability_id(
    correlation_result: CorrelationResult,
    *,
    external_record_id: str,
    source_code: str,
    source_run_id: int,
) -> int:
    vulnerability_id = _single_matching_cve_vulnerability_id(
        correlation_result,
        external_record_id=external_record_id,
    )
    if vulnerability_id is None:
        raise SyncExecutionError(
            source_code, source_run_id, "NVD_EXTRACTION_ERROR"
        )
    return vulnerability_id


def _single_matching_cve_vulnerability_id(
    correlation_result: CorrelationResult,
    *,
    external_record_id: str,
) -> int | None:
    identifiers = correlation_result.resolution.identifiers
    processed = correlation_result.identifiers_processed
    if len(identifiers) != 1 or len(processed) != 1:
        return None

    identifier = identifiers[0]
    correlated = processed[0]
    if (
        correlated.identifier != identifier
        or identifier.namespace != "cve"
        or identifier.value != external_record_id
    ):
        return None
    return correlated.vulnerability_id


def _single_resolved_cve_vulnerability_id(
    correlation_result: CorrelationResult,
) -> int | None:
    """Return the single processed CVE vulnerability when resolution is singular.

    Used by sources whose record identity is not itself a CVE identifier —
    Ubuntu OVAL records are keyed by OVAL definition ID and carry the CVE in
    their references. The identifier still comes from this record's own
    resolution; non-singular resolution stays correlation evidence only.
    """
    identifiers = correlation_result.resolution.identifiers
    processed = correlation_result.identifiers_processed
    if len(identifiers) != 1 or len(processed) != 1:
        return None

    identifier = identifiers[0]
    correlated = processed[0]
    if correlated.identifier != identifier or identifier.namespace != "cve":
        return None
    return correlated.vulnerability_id


class _SavedRevisionPayloadError(ValueError):
    """Saved revision payload cannot be loaded as a JSON object."""


def _load_saved_revision_payload(
    connection: Connection,
    *,
    source_record_id: int,
    source_record_revision_id: int,
) -> dict:
    revision = SourceRecordRevision.__table__
    payload_json = connection.execute(
        select(revision.c.payload_json)
        .where(revision.c.id == source_record_revision_id)
        .where(revision.c.source_record_id == source_record_id)
    ).scalar_one_or_none()
    if payload_json is None:
        raise _SavedRevisionPayloadError("source_record_revision_not_found")
    try:
        payload = json.loads(payload_json)
    except (json.JSONDecodeError, TypeError, RecursionError) as error:
        raise _SavedRevisionPayloadError("saved_payload_json_invalid") from error
    if not isinstance(payload, dict):
        raise _SavedRevisionPayloadError("saved_payload_not_object")
    return payload


def _catchup_upper_bound(value: datetime, created_at: datetime) -> datetime:
    """Validate the Clock handoff time and normalize it to UTC."""
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise SyncStateConsistencyError(
            "Clock.now() must return a timezone-aware datetime for Catch-up."
        )
    try:
        offset = value.utcoffset()
        normalized = value.astimezone(timezone.utc)
    except Exception as error:
        raise SyncStateConsistencyError(
            "Clock.now() returned an invalid Catch-up boundary."
        ) from error
    if offset is None:
        raise SyncStateConsistencyError(
            "Clock.now() must return a timezone-aware datetime for Catch-up."
        )
    if normalized <= created_at:
        raise SyncStateConsistencyError(
            "Catch-up upper bound must be later than initial session creation."
        )
    return normalized


def _phase_upper_bound(session: ActiveSyncSession) -> datetime:
    bounds = {
        "initial_history": session.history_upper_bound,
        "initial_catchup": session.catchup_upper_bound,
        "incremental": session.target_watermark,
        "reconciliation": session.reconciliation_upper_bound,
    }
    upper_bound = bounds.get(session.phase)
    if upper_bound is None:
        raise SyncStateConsistencyError(
            "ActiveSyncSession has no upper bound for its current phase."
        )
    return upper_bound


def _validate_persistence_arguments(
    source_id: int, source_run_id: int, source_code: str
) -> None:
    if type(source_id) is not int or source_id < 1:
        raise SyncConfigurationError("source_id must be a positive integer.")
    if type(source_run_id) is not int or source_run_id < 1:
        raise SyncConfigurationError("source_run_id must be a positive integer.")
    if not isinstance(source_code, str) or not source_code.strip():
        raise SyncConfigurationError("source_code must be a non-empty string.")


def _validate_collector_page(
    page: CollectorPage, source_code: str, source_run_id: int
) -> None:
    if not isinstance(page, CollectorPage):
        raise SyncExecutionError(source_code, source_run_id, "INVALID_COLLECTOR_PAGE")
    if not isinstance(page.records, tuple) or any(
        not isinstance(record, RawSourceRecord) for record in page.records
    ):
        raise SyncExecutionError(source_code, source_run_id, "INVALID_COLLECTOR_PAGE")
    if not isinstance(page.has_more, bool):
        raise SyncExecutionError(source_code, source_run_id, "INVALID_COLLECTOR_PAGE")
    if page.next_cursor is not None and not isinstance(page.next_cursor, str):
        raise SyncExecutionError(source_code, source_run_id, "INVALID_COLLECTOR_PAGE")
    if page.has_more:
        if page.next_cursor is None or not page.next_cursor.strip():
            raise SyncExecutionError(
                source_code, source_run_id, "INVALID_COLLECTOR_PAGE"
            )
    elif page.next_cursor is not None:
        raise SyncExecutionError(source_code, source_run_id, "INVALID_COLLECTOR_PAGE")


def _serialize_records(
    records: tuple[RawSourceRecord, ...],
    source_code: str,
    source_run_id: int,
    *,
    phase: str | None = None,
    window_index: int | None = None,
) -> list[bytes]:
    serialized: list[bytes] = []
    for record in records:
        if not isinstance(record.payload, dict):
            raise SyncExecutionError(
                source_code,
                source_run_id,
                "SOURCE_RECORD_INVALID",
                diagnostic_context=_record_validation_diagnostic(
                    source_code,
                    record,
                    "payload_not_dict",
                    None,
                    phase=phase,
                    window_index=window_index,
                ),
            )
        try:
            payload_json = json.dumps(
                record.payload,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8", errors="strict")
        except UnicodeEncodeError as error:
            raise SyncExecutionError(
                source_code,
                source_run_id,
                "SOURCE_RECORD_INVALID",
                diagnostic_context=_record_validation_diagnostic(
                    source_code,
                    record,
                    "payload_utf8_encoding_failed",
                    None,
                    phase=phase,
                    window_index=window_index,
                ),
            ) from error
        except (TypeError, ValueError, OverflowError, RecursionError) as error:
            raise SyncExecutionError(
                source_code,
                source_run_id,
                "SOURCE_RECORD_INVALID",
                diagnostic_context=_record_validation_diagnostic(
                    source_code,
                    record,
                    "payload_json_serialization_failed",
                    None,
                    phase=phase,
                    window_index=window_index,
                ),
            ) from error
        serialized.append(payload_json)
    return serialized


def _record_validation_diagnostic(
    source_code: str,
    record: RawSourceRecord | None,
    category: str | None,
    payload_size_bytes: int | None,
    session: ActiveSyncSession | None = None,
    *,
    phase: str | None = None,
    window_index: int | None = None,
) -> RecordValidationDiagnostic | None:
    if category is None:
        return None
    if session is not None:
        phase = session.phase
        window_index = session.window_index
    external_record_id = None
    if (
        source_code in {"nvd", "cisa_kev", "nginx_security"}
        and record is not None
        and isinstance(record.external_record_id, str)
        and _NVD_CVE_ID_PATTERN.fullmatch(record.external_record_id)
    ):
        external_record_id = record.external_record_id
    return RecordValidationDiagnostic(
        external_record_id=external_record_id,
        category=category,
        payload_size_bytes=payload_size_bytes,
        phase=phase,
        window_index=window_index,
    )


_RETRYABLE_COLLECTOR_ERRORS = (
    CollectorNetworkError,
    CollectorTimeoutError,
    CollectorRateLimitError,
)


class _RunBudgetExhausted(Exception):
    """Internal signal that a scheduled run exhausted its time budget."""


def _fetch_page_with_retries(
    collector: Collector,
    *,
    cursor: str | None,
    policy: SyncPolicy,
    clock: Clock,
    sleeper: Sleeper,
    run_started_monotonic: float,
    source_code: str,
    source_run_id: int,
    before_fetch: Callable[[], SyncContext],
) -> CollectorPage:
    """Retry temporary collector failures within the scheduled run budget."""
    attempts = policy.network.max_attempts
    deadline = run_started_monotonic + policy.execution.max_run_duration_seconds
    for attempt in range(attempts):
        if clock.monotonic() >= deadline:
            raise _RunBudgetExhausted("SourceRun time limit was reached.")
        context = before_fetch()
        if clock.monotonic() >= deadline:
            raise _RunBudgetExhausted("SourceRun time limit was reached.")
        if not isinstance(context, SyncContext):
            raise SyncStateConsistencyError(
                "Scheduled Fetch requires a valid SyncContext."
            )
        try:
            page = collector.fetch_page(cursor, context)
        except _RETRYABLE_COLLECTOR_ERRORS:
            remaining = deadline - clock.monotonic()
            if remaining <= 0:
                raise _RunBudgetExhausted("SourceRun time limit was reached.")
            if attempt + 1 >= attempts:
                raise
            delay = policy.network.retry_delays_seconds[attempt]
            if delay >= remaining:
                raise _RunBudgetExhausted("SourceRun time limit was reached.")
            sleeper.sleep(delay)
            continue
        if clock.monotonic() >= deadline:
            raise _RunBudgetExhausted("SourceRun time limit was reached.")
        return page
    raise SyncExecutionError(source_code, source_run_id, "SYNC_INTERNAL_ERROR")


def run_source_sync(
    engine: Engine,
    collector: Collector,
    *,
    max_pages: int | None = None,
    decision: ScheduleDecision | None = None,
    policy: SyncPolicy | None = None,
    clock: Clock | None = None,
    sleeper: Sleeper | None = None,
) -> SyncResult:
    """Fetch and persist a bounded sequence of pages for one source."""
    source_code = getattr(collector, "source_code", None)
    if not isinstance(source_code, str) or not source_code.strip():
        raise SyncConfigurationError("collector.source_code must be non-empty text.")
    if not callable(getattr(collector, "fetch_page", None)):
        raise SyncConfigurationError("collector.fetch_page must be callable.")
    if decision is not None:
        if not isinstance(decision, ScheduleDecision):
            raise SyncConfigurationError("decision must be a ScheduleDecision.")
        if not isinstance(policy, SyncPolicy):
            raise SyncConfigurationError("scheduled execution requires SyncPolicy.")
        if not callable(getattr(clock, "now", None)):
            raise SyncConfigurationError("scheduled execution requires Clock.")
        if not callable(getattr(clock, "monotonic", None)):
            raise SyncConfigurationError("scheduled execution requires Clock.monotonic().")
        if sleeper is None:
            sleeper = SystemSleeper()
        if not callable(getattr(sleeper, "sleep", None)):
            raise SyncConfigurationError("scheduled execution requires Sleeper.")
        if max_pages is not None:
            raise SyncConfigurationError(
                "max_pages is derived from policy for scheduled execution."
            )
        max_pages = policy.execution.max_pages_per_run
    elif max_pages is None:
        raise SyncConfigurationError("max_pages is required for direct execution.")
    if type(max_pages) is not int or max_pages < 1:
        raise SyncConfigurationError("max_pages must be a positive integer.")

    run_started_monotonic = clock.monotonic() if decision is not None else None
    if decision is None:
        acquired = _start_source_run(engine, source_code, max_pages=max_pages)
    else:
        acquired = _start_source_run(
            engine,
            source_code,
            max_pages=max_pages,
            decision=decision,
            policy=policy,
            clock=clock,
        )
    cursor = acquired.cursor
    current_session = acquired.session
    requested_cursors: set[str | None] = {cursor}
    totals = {
        "records_received": 0,
        "records_processed": 0,
        "records_created": 0,
        "records_updated": 0,
    }
    vulnerability_ids: set[int] = set()
    terminal_lifecycle_page = False

    try:
        for page_number in range(1, max_pages + 1):
            terminal_lifecycle_page = False
            if decision is not None:
                page = _fetch_page_with_retries(
                    collector,
                    cursor=cursor,
                    policy=policy,
                    clock=clock,
                    sleeper=sleeper,
                    run_started_monotonic=run_started_monotonic,
                    source_code=source_code,
                    source_run_id=acquired.source_run_id,
                    before_fetch=lambda: _assert_fetch_allowed(
                        engine,
                        source_id=acquired.source_id,
                        source_run_id=acquired.source_run_id,
                        source_code=source_code,
                        clock=clock,
                        expected_session=current_session,
                        expected_cursor=cursor,
                        require_session=True,
                    ),
                )
            else:
                _assert_fetch_allowed(
                    engine,
                    source_id=acquired.source_id,
                    source_run_id=acquired.source_run_id,
                    source_code=source_code,
                    clock=clock,
                    expected_session=None,
                    expected_cursor=cursor,
                    require_session=False,
                )
                page = collector.fetch_page(cursor)
            _validate_collector_page(page, source_code, acquired.source_run_id)
            terminal_lifecycle_page = (
                current_session is not None
                and current_session.mode in {"incremental", "reconciliation"}
                and not page.has_more
                and current_session.window_end == _phase_upper_bound(current_session)
            )
            if page.has_more and page.next_cursor in requested_cursors:
                raise SyncExecutionError(
                    source_code, acquired.source_run_id, "CURSOR_CYCLE"
                )

            page_result = _persist_page(
                engine,
                source_id=acquired.source_id,
                source_run_id=acquired.source_run_id,
                source_code=source_code,
                page=page,
                requested_cursor=cursor,
                expected_session=current_session if decision is not None else None,
                policy=policy if decision is not None else None,
                clock=clock if decision is not None else None,
                retry_page=(
                    decision
                    if page_number == 1
                    and decision is not None
                    and decision.action is ScheduleAction.RETRY_PAGE
                    else None
                ),
            )
            for counter_name in totals:
                totals[counter_name] += getattr(page_result, counter_name)
            vulnerability_ids.update(page_result.vulnerability_ids)

            if page_result.terminal_finalized:
                return SyncResult(
                    source_code=source_code,
                    source_run_id=acquired.source_run_id,
                    status="succeeded",
                    **totals,
                    next_cursor=None,
                    more_pages=False,
                    session_pending=False,
                    vulnerability_ids=tuple(sorted(vulnerability_ids)),
                )

            if page_result.run_finished:
                raise SyncExecutionError(
                    source_code, acquired.source_run_id, "SOURCE_DISABLED"
                )

            if page_result.window_advanced or page_result.phase_advanced:
                current_session = page_result.session
                cursor = None
                requested_cursors = {None}
                if current_session is None:
                    raise SyncStateConsistencyError(
                        "Session transition did not return its persisted plan."
                    )
                if page_number == max_pages or (
                    decision is not None
                    and clock.monotonic()
                    >= run_started_monotonic
                    + policy.execution.max_run_duration_seconds
                ):
                    _finalize_success(
                        engine,
                        source_id=acquired.source_id,
                        source_run_id=acquired.source_run_id,
                        pagination_complete=False,
                    )
                    return SyncResult(
                        source_code=source_code,
                        source_run_id=acquired.source_run_id,
                        status="succeeded",
                        **totals,
                        next_cursor=None,
                        more_pages=False,
                        session_pending=current_session is not None,
                        vulnerability_ids=tuple(sorted(vulnerability_ids)),
                    )
                continue

            run_deadline_reached = (
                decision is not None
                and clock.monotonic()
                >= run_started_monotonic + policy.execution.max_run_duration_seconds
            )

            if not page.has_more:
                _finalize_success(
                    engine,
                    source_id=acquired.source_id,
                    source_run_id=acquired.source_run_id,
                    # A completed window is not necessarily a completed session.
                    pagination_complete=current_session is None,
                )
                return SyncResult(
                    source_code=source_code,
                    source_run_id=acquired.source_run_id,
                    status="succeeded",
                    **totals,
                    next_cursor=None,
                    more_pages=False,
                    session_pending=current_session is not None,
                    vulnerability_ids=tuple(sorted(vulnerability_ids)),
                )

            cursor = page.next_cursor
            requested_cursors.add(cursor)
            if page_number == max_pages or run_deadline_reached:
                _finalize_success(
                    engine,
                    source_id=acquired.source_id,
                    source_run_id=acquired.source_run_id,
                    pagination_complete=False,
                )
                return SyncResult(
                    source_code=source_code,
                    source_run_id=acquired.source_run_id,
                    status="succeeded",
                    **totals,
                    next_cursor=cursor,
                    more_pages=True,
                    session_pending=current_session is not None,
                    vulnerability_ids=tuple(sorted(vulnerability_ids)),
                )
    except _RunBudgetExhausted:
        _finalize_success(
            engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            pagination_complete=False,
        )
        return SyncResult(
            source_code=source_code,
            source_run_id=acquired.source_run_id,
            status="succeeded",
            **totals,
            next_cursor=cursor,
            more_pages=cursor is not None,
            session_pending=current_session is not None,
            vulnerability_ids=tuple(sorted(vulnerability_ids)),
        )
    except (SyncLeaseLostError, SyncNeedsReviewError):
        raise
    except SyncStaleDecisionError:
        if terminal_lifecycle_page:
            raise
        _finalize_noop(
            engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
        )
        raise
    except SyncExecutionError as error:
        if error.error_code == "SOURCE_DISABLED" or terminal_lifecycle_page:
            raise
        # Record before finalization so the cooldown survives a finalization
        # failure; recording never replaces the primary error below.
        _record_scheduled_page_error(
            engine,
            decision=decision,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code=source_code,
            session=current_session,
            cursor=cursor,
            original_error=error,
            clock=clock,
        )
        _raise_after_failure_finalization(
            engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code=source_code,
            original_error=error,
        )
    except Exception as error:
        if terminal_lifecycle_page:
            raise
        _record_scheduled_page_error(
            engine,
            decision=decision,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code=source_code,
            session=current_session,
            cursor=cursor,
            original_error=error,
            clock=clock,
        )
        _raise_after_failure_finalization(
            engine,
            source_id=acquired.source_id,
            source_run_id=acquired.source_run_id,
            source_code=source_code,
            original_error=error,
        )

    raise AssertionError("Pagination loop exited without finalizing the run.")


def _assert_fetch_allowed(
    engine: Engine,
    *,
    source_id: int,
    source_run_id: int,
    source_code: str,
    clock: Clock | None,
    expected_session: ActiveSyncSession | None,
    expected_cursor: str | None,
    require_session: bool,
) -> SyncContext | None:
    enabled, context = _check_source_enabled(
        engine,
        source_id=source_id,
        source_run_id=source_run_id,
        source_code=source_code,
        clock=clock,
        expected_session=expected_session,
        expected_cursor=expected_cursor,
        require_session=require_session,
    )
    if not enabled:
        raise SyncExecutionError(source_code, source_run_id, "SOURCE_DISABLED")
    return context


def _check_source_enabled(
    engine: Engine,
    *,
    source_id: int,
    source_run_id: int,
    source_code: str,
    clock: Clock | None = None,
    expected_session: ActiveSyncSession | None,
    expected_cursor: str | None,
    require_session: bool,
) -> tuple[bool, SyncContext | None]:
    state = SourceSyncState.__table__
    source = Source.__table__
    review_blocked = False
    with _begin_immediate(engine) as connection:
        _verify_lease(
            connection,
            source_id=source_id,
            source_run_id=source_run_id,
        )
        state_row = connection.execute(
            select(
                state.c.status,
                state.c.needs_review,
                state.c.cursor,
                state.c.active_sync_session,
            ).where(
                state.c.source_id == source_id
            )
        ).one_or_none()
        if state_row is None or state_row.status != "running":
            raise SyncStateConsistencyError(
                "The current lease requires a running SourceSyncState."
            )
        source_row = connection.execute(
            select(source.c.code, source.c.enabled).where(source.c.id == source_id)
        ).one_or_none()
        if source_row is None:
            raise SyncStateConsistencyError("Source for the active run is missing.")
        if source_row.code != source_code:
            raise SyncConfigurationError(
                "collector.source_code does not match the acquired source."
            )
        if not source_row.enabled:
            _finalize_source_disabled(
                connection,
                source_id=source_id,
                source_run_id=source_run_id,
            )
            return False, None
        if state_row.needs_review and (
            source_row.code == "nvd"
            or (
                source_row.code
                in {"cisa_kev", "nginx_security", "ubuntu_oval_cve_resolute"}
                and require_session
            )
        ):
            review_blocked = True
        context = None
        if require_session:
            if expected_session is None:
                raise SyncStateConsistencyError(
                    "Scheduled Fetch has no acquired ActiveSyncSession."
                )
            try:
                saved_session = deserialize_active_sync_session(
                    state_row.active_sync_session
                )
            except SyncSessionFormatError as error:
                raise SyncStateConsistencyError(
                    "ActiveSyncSession became invalid before Fetch."
                ) from error
            if saved_session != expected_session:
                raise SyncStateConsistencyError(
                    "ActiveSyncSession changed after lease acquisition."
                )
            if state_row.cursor != expected_cursor:
                raise SyncStateConsistencyError(
                    "Saved cursor changed before scheduled Fetch."
                )
            context = _context_from_session(saved_session)
    if review_blocked:
        _finalize_noop(
            engine,
            source_id=source_id,
            source_run_id=source_run_id,
        )
        raise SyncNeedsReviewError("Source entered needs_review before Fetch.")
    return True, context


def _context_from_session(session: ActiveSyncSession) -> SyncContext:
    """Build one page context from the immutable persisted session plan."""
    if not isinstance(session, ActiveSyncSession):
        raise SyncStateConsistencyError("ActiveSyncSession is required for Fetch.")
    return SyncContext(
        mode=session.mode,
        phase=session.phase,
        session_id=session.session_id,
        window_index=session.window_index,
        window_start=session.window_start,
        window_end=session.window_end,
        historical_start=session.historical_start,
        initial_session_started_at=(
            session.created_at if session.mode == "initial" else None
        ),
    )


def _finalize_noop(
    engine: Engine,
    *,
    source_id: int,
    source_run_id: int,
) -> None:
    """Release a run without recording a failed/successful synchronization."""
    now_text = _format_utc_timestamp(datetime.now(timezone.utc))
    run = SourceRun.__table__
    state = SourceSyncState.__table__
    with _begin_immediate(engine) as connection:
        _verify_lease(
            connection,
            source_id=source_id,
            source_run_id=source_run_id,
        )
        updated_run = connection.execute(
            update(run)
            .where(run.c.id == source_run_id)
            .where(run.c.source_id == source_id)
            .where(run.c.status == "running")
            .values(status="succeeded", finished_at=now_text, error_code=None)
        )
        if updated_run.rowcount != 1:
            raise SyncLeaseLostError("SourceRun changed during no-op finalization.")
        updated_state = connection.execute(
            update(state)
            .where(state.c.source_id == source_id)
            .where(state.c.status == "running")
            .where(state.c.active_run_id == source_run_id)
            .values(
                status="succeeded",
                active_run_id=None,
                lease_expires_at=None,
                updated_at=now_text,
            )
        )
        if updated_state.rowcount != 1:
            raise SyncLeaseLostError("SourceSyncState changed during no-op finalization.")


def _finalize_source_disabled(
    connection: Connection,
    *,
    source_id: int,
    source_run_id: int,
) -> None:
    """Close a disabled source run inside its caller's active transaction."""
    _verify_lease(
        connection,
        source_id=source_id,
        source_run_id=source_run_id,
    )
    run = SourceRun.__table__
    state = SourceSyncState.__table__
    state_status = connection.execute(
        select(state.c.status).where(state.c.source_id == source_id)
    ).scalar_one_or_none()
    if state_status != "running":
        raise SyncStateConsistencyError(
            "SOURCE_DISABLED finalization requires a running SourceSyncState."
        )

    now_text = _format_utc_timestamp(datetime.now(timezone.utc))
    updated_run = connection.execute(
        update(run)
        .where(run.c.id == source_run_id)
        .where(run.c.source_id == source_id)
        .where(run.c.status == "running")
        .values(status="failed", finished_at=now_text, error_code="SOURCE_DISABLED")
    )
    if updated_run.rowcount != 1:
        raise SyncLeaseLostError("SourceRun changed before SOURCE_DISABLED finalization.")
    updated_state = connection.execute(
        update(state)
        .where(state.c.source_id == source_id)
        .where(state.c.status == "running")
        .where(state.c.active_run_id == source_run_id)
        .values(
            status="failed",
            last_error_code="SOURCE_DISABLED",
            active_run_id=None,
            lease_expires_at=None,
            updated_at=now_text,
        )
    )
    if updated_state.rowcount != 1:
        raise SyncLeaseLostError(
            "SourceSyncState changed before SOURCE_DISABLED finalization."
        )


def _finalize_success(
    engine: Engine,
    *,
    source_id: int,
    source_run_id: int,
    pagination_complete: bool,
) -> None:
    if not isinstance(pagination_complete, bool):
        raise SyncConfigurationError("pagination_complete must be a bool.")

    run = SourceRun.__table__
    state = SourceSyncState.__table__
    with _begin_immediate(engine) as connection:
        _verify_lease(
            connection,
            source_id=source_id,
            source_run_id=source_run_id,
        )
        state_status = connection.execute(
            select(state.c.status).where(state.c.source_id == source_id)
        ).scalar_one_or_none()
        if state_status != "running":
            raise SyncStateConsistencyError(
                "Success finalization requires a running SourceSyncState."
            )

        now_text = _format_utc_timestamp(datetime.now(timezone.utc))
        updated_run = connection.execute(
            update(run)
            .where(run.c.id == source_run_id)
            .where(run.c.source_id == source_id)
            .where(run.c.status == "running")
            .values(status="succeeded", finished_at=now_text, error_code=None)
        )
        if updated_run.rowcount != 1:
            raise SyncLeaseLostError("SourceRun changed before success finalization.")

        state_values = {
            "status": "succeeded",
            "consecutive_failures": 0,
            "last_error_code": None,
            "active_run_id": None,
            "lease_expires_at": None,
            "updated_at": now_text,
        }
        if pagination_complete:
            state_values["last_success_at"] = now_text
        updated_state = connection.execute(
            update(state)
            .where(state.c.source_id == source_id)
            .where(state.c.status == "running")
            .where(state.c.active_run_id == source_run_id)
            .values(**state_values)
        )
        if updated_state.rowcount != 1:
            raise SyncLeaseLostError(
                "SourceSyncState changed before success finalization."
            )


def _finalize_failure(
    engine: Engine,
    *,
    source_id: int,
    source_run_id: int,
    error_code: str,
    diagnostic_context: RecordValidationDiagnostic | None = None,
) -> None:
    if error_code not in SYNC_EXECUTION_ERROR_CODES:
        raise SyncConfigurationError("error_code is not a registered synchronization code.")
    if error_code == "SOURCE_DISABLED":
        raise SyncConfigurationError("SOURCE_DISABLED uses its dedicated finalizer.")

    run = SourceRun.__table__
    state = SourceSyncState.__table__
    diagnostic_json = None
    if diagnostic_context is not None:
        try:
            diagnostic_json = diagnostic_context.to_json()
        except Exception:
            diagnostic_json = None
    with _begin_immediate(engine) as connection:
        _verify_lease(
            connection,
            source_id=source_id,
            source_run_id=source_run_id,
        )
        state_status = connection.execute(
            select(state.c.status).where(state.c.source_id == source_id)
        ).scalar_one_or_none()
        if state_status != "running":
            raise SyncStateConsistencyError(
                "Failure finalization requires a running SourceSyncState."
            )

        now_text = _format_utc_timestamp(datetime.now(timezone.utc))
        updated_run = connection.execute(
            update(run)
            .where(run.c.id == source_run_id)
            .where(run.c.source_id == source_id)
            .where(run.c.status == "running")
            .values(status="failed", finished_at=now_text, error_code=error_code)
        )
        if updated_run.rowcount != 1:
            raise SyncLeaseLostError("SourceRun changed before failure finalization.")
        if diagnostic_json is not None:
            try:
                with connection.begin_nested():
                    connection.execute(
                        update(run)
                        .where(run.c.id == source_run_id)
                        .where(run.c.source_id == source_id)
                        .where(run.c.status == "failed")
                        .values(diagnostic_context=diagnostic_json)
                    )
            except Exception as error:
                # Diagnostics are best-effort; the failed status remains in the outer transaction.
                logger.warning(
                    "Could not persist diagnostic context "
                    "(error_code=%s, source_run_id=%s, error_type=%s)",
                    error_code,
                    source_run_id,
                    type(error).__name__,
                )
        updated_state = connection.execute(
            update(state)
            .where(state.c.source_id == source_id)
            .where(state.c.status == "running")
            .where(state.c.active_run_id == source_run_id)
            .values(
                status="failed",
                last_error_code=error_code,
                consecutive_failures=state.c.consecutive_failures + 1,
                active_run_id=None,
                lease_expires_at=None,
                updated_at=now_text,
            )
        )
        if updated_state.rowcount != 1:
            raise SyncLeaseLostError(
                "SourceSyncState changed before failure finalization."
            )


def _record_scheduled_page_error(
    engine: Engine,
    *,
    decision: ScheduleDecision | None,
    source_id: int,
    source_run_id: int,
    source_code: str,
    session: ActiveSyncSession | None,
    cursor: str | None,
    original_error: Exception,
    clock: Clock | None,
) -> None:
    """Record one qualifying scheduled page failure for the retry lifecycle.

    Runs in its own fenced transaction before failure finalization, so the
    cooldown and review state survive a finalization failure. Never raises:
    a recording problem must not replace the primary error or the normal
    failure finalization. Only scheduled Ubuntu OVAL sessions are recorded.
    """
    if decision is None or session is None:
        return
    if source_code != _PAGE_ERROR_RECORDING_SOURCE_CODE:
        return
    primary_error = _to_sync_execution_error(
        original_error, source_code=source_code, source_run_id=source_run_id
    )
    if not is_qualifying_page_error_code(primary_error.error_code):
        return
    if clock is None or not callable(getattr(clock, "now", None)):
        logger.warning(
            "Cannot record page error without Clock (source_run_id=%s).",
            source_run_id,
        )
        return

    try:
        failure_time = clock.now()
        if (
            not isinstance(failure_time, datetime)
            or failure_time.tzinfo is None
            or failure_time.utcoffset() is None
        ):
            raise ValueError("Clock.now() must return an aware datetime.")
        failure_time = failure_time.astimezone(timezone.utc)
    except Exception as error:
        logger.warning(
            "Could not read a valid failure time for page-error recording "
            "(source_run_id=%s, error_type=%s).",
            source_run_id,
            type(error).__name__,
        )
        return

    errors = SyncPageError.__table__
    state = SourceSyncState.__table__
    try:
        with _begin_immediate(engine) as connection:
            _verify_lease(
                connection,
                source_id=source_id,
                source_run_id=source_run_id,
            )
            state_row = connection.execute(
                select(state.c.status, state.c.cursor, state.c.active_sync_session).where(
                    state.c.source_id == source_id
                )
            ).mappings().one_or_none()
            if state_row is None or state_row["status"] != "running":
                raise SyncStateConsistencyError(
                    "Page-error recording requires a running SourceSyncState."
                )
            if state_row["cursor"] != cursor:
                raise SyncStaleDecisionError(
                    "Cursor changed before page-error recording."
                )
            try:
                saved_session = deserialize_active_sync_session(
                    state_row["active_sync_session"]
                )
            except SyncSessionFormatError as error:
                raise SyncStateConsistencyError(
                    "ActiveSyncSession changed or became invalid during "
                    "page-error recording."
                ) from error
            if saved_session != session:
                raise SyncStateConsistencyError(
                    "ActiveSyncSession changed before page-error recording."
                )

            page_error_key = make_page_error_key(
                session.session_id,
                session.phase,
                session.window_index,
                cursor,
            )
            now_text = _format_utc_timestamp(failure_time)
            existing = connection.execute(
                select(
                    errors.c.id,
                    errors.c.page_error_key,
                    errors.c.session_id,
                    errors.c.phase,
                    errors.c.window_index,
                ).where(errors.c.source_id == source_id)
            ).mappings().one_or_none()
            if existing is None:
                connection.execute(
                    errors.insert().values(
                        source_id=source_id,
                        page_error_key=page_error_key,
                        session_id=session.session_id,
                        phase=session.phase,
                        window_index=session.window_index,
                        failure_count=1,
                        next_retry_at=_format_utc_timestamp(
                            page_retry_due_at(failure_time)
                        ),
                        last_error_code=primary_error.error_code,
                        created_at=now_text,
                        updated_at=now_text,
                    )
                )
                return

            same_page = (
                existing["page_error_key"] == page_error_key
                and existing["session_id"] == session.session_id
                and existing["phase"] == session.phase
                and existing["window_index"] == session.window_index
            )
            if not same_page:
                raise SyncStaleDecisionError(
                    "Existing page error belongs to a different page; "
                    "recording refused without mutating it."
                )

            updated_error = connection.execute(
                update(errors)
                .where(errors.c.source_id == source_id)
                .where(errors.c.page_error_key == existing["page_error_key"])
                .where(errors.c.session_id == existing["session_id"])
                .where(errors.c.phase == existing["phase"])
                .where(errors.c.window_index == existing["window_index"])
                .values(
                    failure_count=errors.c.failure_count + 1,
                    last_error_code=primary_error.error_code,
                    updated_at=now_text,
                )
            )
            if updated_error.rowcount != 1:
                raise SyncStaleDecisionError(
                    "Page error changed during repeat-failure recording."
                )
            # The second failure on one page sets needs_review; the existing
            # next_retry_at stays untouched (recovery is manual, §9).
            updated_state = connection.execute(
                update(state)
                .where(state.c.source_id == source_id)
                .where(state.c.status == "running")
                .values(needs_review=1, updated_at=now_text)
            )
            if updated_state.rowcount != 1:
                raise SyncLeaseLostError(
                    "SourceSyncState changed before needs_review was set."
                )
    except Exception as recording_error:
        logger.warning(
            "Page-error recording failed (source_run_id=%s, error_type=%s).",
            source_run_id,
            type(recording_error).__name__,
        )


def _raise_after_failure_finalization(
    engine: Engine,
    *,
    source_id: int,
    source_run_id: int,
    source_code: str,
    original_error: Exception,
) -> None:
    primary_error = _to_sync_execution_error(
        original_error, source_code=source_code, source_run_id=source_run_id
    )
    try:
        _finalize_failure(
            engine,
            source_id=source_id,
            source_run_id=source_run_id,
            error_code=primary_error.error_code,
            diagnostic_context=primary_error.diagnostic_context,
        )
    except Exception as finalization_error:
        primary_error.finalization_error = finalization_error

    if primary_error is original_error:
        raise primary_error
    raise primary_error from original_error


def _to_sync_execution_error(
    error: Exception, *, source_code: str, source_run_id: int
) -> SyncExecutionError:
    if isinstance(error, SyncExecutionError):
        return error
    if isinstance(error, SQLAlchemyError):
        error_code = "DATABASE_ERROR"
    else:
        error_code = "SYNC_INTERNAL_ERROR"
        for exception_type, controlled_code in _COLLECTOR_ERROR_CODES:
            if isinstance(error, exception_type):
                error_code = controlled_code
                break
    return SyncExecutionError(source_code, source_run_id, error_code)
