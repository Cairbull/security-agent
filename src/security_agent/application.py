"""Application composition for a targeted NVD synchronization run."""

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from typing import Callable, Type

import httpx
from sqlalchemy import select

from security_agent import __version__
from security_agent.assessment.assessment_aggregator import (
    AssessmentAggregationInput,
    AssessmentAggregator,
    AssessmentEvaluationResult,
)
from security_agent.assessment.assessment_draft_builder import (
    UbuntuAssessmentDraftResult,
    UbuntuAssessmentRecordFacts,
    UbuntuAssessmentScope,
    build_ubuntu_assessment_draft,
)
from security_agent.assessment.assessment_policy_materializer import (
    AssessmentPolicyMaterializer,
)
from security_agent.assessment.chain import (
    CHAIN_STATUS_EMPTY,
    CHAIN_STATUS_INVALID,
    load_chain_rows,
    resolve_chain,
)
from security_agent.assessment.claim_context_preparation import ClaimContextPreparer
from security_agent.assessment.claim_evaluation import (
    ClaimApplicabilityEvaluator,
    ClaimEvaluationInput,
    ClaimEvaluator,
    InventoryComponentRef,
    InventoryVersionSource,
)
from security_agent.assessment.claim_selection import ClaimSelectionPolicy
from security_agent.assessment.condition_evaluation import (
    ClaimConditionContextResult,
    ClaimConditionProvenance,
    ConditionContextProducer,
    ConditionStructure,
    ConditionTruth,
    ExpressionCompleteness,
)
from security_agent.assessment.fingerprint import AssessmentFingerprintService
from security_agent.assessment.hashing import CanonicalJSON, InputContentHasher
from security_agent.assessment.inventory_snapshot_loader import InventorySnapshotLoader
from security_agent.assessment.prefilter import (
    REASON_PREFILTER_ERROR,
    REASON_VALIDATION_UNAVAILABLE as REASON_PREFILTER_VALIDATION_UNAVAILABLE,
    AssessmentPrefilter,
    PrefilterResult,
)
from security_agent.assessment.product_evaluation import ProductEvaluator
from security_agent.assessment.product_evaluation_preparation import (
    ProductEvaluationPreparer,
)
from security_agent.assessment.production_policy import (
    EXPECTED_OS_DISTRIBUTION_NAME,
    EXPECTED_OS_DISTRIBUTION_VERSION,
    NVD_EXTRACTOR_CODE,
    NVD_EXTRACTOR_VERSION,
    NVD_SOURCE_CODE,
    NVD_SUPPORTED_PRODUCT_NAMES,
    PRODUCTION_ASSESSMENT_POLICY,
    PRODUCTION_INVENTORY_VERSION_SCHEMES,
    PRODUCTION_POLICY_VERSION,
    PRODUCTION_SELECTION_ALIAS_RULES,
    PRODUCTION_VERSION_INTERPRETATION_POLICY,
    SELECTION_ALIAS_RULESET_VERSION,
    UBUNTU_ASSESSMENT_ECOSYSTEM,
    UBUNTU_OVAL_EXTRACTOR_CODE,
    UBUNTU_OVAL_SOURCE_CODE,
    UBUNTU_SUPPORTED_PRODUCT_NAMES,
    create_production_product_matcher,
    create_production_version_comparator_registry,
)
from security_agent.assessment.selection_coverage import (
    ExtractorApplicability,
    SelectionCoverage,
    SelectionCoverageStatus,
    build_selection_coverage,
)
from security_agent.assessment.stored_result_integrity import (
    StoredResultIntegrityValidator,
)
from security_agent.assessment.shadow_validation import (
    ASSESSMENT_RESULT_ERROR,
    ASSESSMENT_RESULT_GUARD_SKIPPED,
    ASSESSMENT_RESULT_PERSISTED,
    ASSESSMENT_RESULT_UNCHANGED,
    REASON_SHADOW_VALIDATION_ERROR,
    SHADOW_DECISION_ASSESS_VALIDATION_ERROR,
    SHADOW_OUTCOME_ASSESSMENT_ERROR_AFTER_WOULD_SKIP,
    SHADOW_OUTCOME_ASSESSMENT_FAILED,
    SHADOW_OUTCOME_CONSERVATIVE_MISS,
    SHADOW_OUTCOME_CORRECT_ASSESSMENT,
    SHADOW_OUTCOME_CORRECT_SKIP,
    SHADOW_OUTCOME_FALSE_SKIP,
    SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT,
    SHADOW_OUTCOME_GUARD_NOT_COMPARABLE,
    ShadowAssessmentValidator,
    ShadowCandidateDiagnostics,
    ShadowValidationResult,
    build_shadow_candidate_diagnostics,
    classify_shadow_outcome,
)
from security_agent.assessment.version_scope_compatibility import (
    PRODUCTION_VERSION_SCOPE_COMPATIBILITY_REGISTRY,
)
from security_agent.assessment_notification_integration import (
    AssessmentNotificationIntegration,
)
from security_agent.collectors.cisa_kev import CisaKevCollector
from security_agent.collectors.nginx_security import NginxSecurityCollector
from security_agent.collectors.nvd import NvdCollector
from security_agent.collectors.nvd_http import create_nvd_http_client
from security_agent.collectors.ubuntu_oval import UbuntuOvalCollector
from security_agent.config import Settings
from security_agent.db import create_sqlite_engine
from security_agent.inventory.models import InventorySnapshot, InventorySnapshotSeal
from security_agent.sync.clock import SystemClock
from security_agent.sync.engine import run_source_sync
from security_agent.sync.models import SyncResult
from security_agent.sync.scheduler import SyncScheduler
from security_agent.sync.scheduler_models import ScheduleAction, ScheduleDecision
from security_agent.sync.scheduler_repository import SqliteSchedulerRepository
from security_agent.sources.models import Source, SourceRecord
from security_agent.vulnerability.models import (
    AffectedProductExtraction,
    Assessment,
    Vulnerability,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)


logger = logging.getLogger(__name__)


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
class PostSyncAssessmentSummary:
    """Outcome of the Ubuntu Assessment phase that follows a terminal sync.

    ``status`` is ``completed`` when the phase ran to the end, ``skipped`` when
    no sealed Inventory snapshot existed, and ``failed`` when the phase itself
    could not be completed. Individual Assessment failures are counted in
    ``failed`` without turning the phase into ``failed``.

    Counters reconcile as ``considered = persisted + unchanged + skipped +
    prefilter_skipped + failed``: ``unchanged`` counts reuse-gate skips of
    the full runner, ``skipped`` counts other full-runner skips (for example
    the distribution guard) and ``prefilter_skipped`` counts candidates the
    conservative prefilter skipped without running the full Assessment.

    The ``shadow_*`` counters classify the Stage 2 shadow validation against
    the full Assessment outcome per candidate. They are diagnostics only: the
    shadow never changed whether an Assessment ran or persisted.
    ``shadow_false_skips`` and ``shadow_false_skip_inconsistencies`` are
    critical findings; ``shadow_assessment_errors_after_would_skip`` is a
    review finding whose failure does not by itself prove the shadow was
    incorrect. With the prefilter flag enabled the shadow does not run and
    its counters stay zero.
    """

    status: str
    inventory_snapshot_id: int | None = None
    considered_vulnerabilities: int = 0
    persisted_assessments: int = 0
    unchanged_assessments: int = 0
    skipped_assessments: int = 0
    prefilter_skipped_assessments: int = 0
    failed_assessments: int = 0
    reason_code: str | None = None
    shadow_correct_skips: int = 0
    shadow_correct_assessments: int = 0
    shadow_conservative_misses: int = 0
    shadow_false_skips: int = 0
    shadow_false_skip_inconsistencies: int = 0
    shadow_assessment_errors_after_would_skip: int = 0
    shadow_guard_skips: int = 0
    shadow_assessment_failures: int = 0


@dataclass(frozen=True)
class NvdSyncResult:
    """Scheduler decision and optional result for a targeted NVD run."""

    decision: ScheduleDecision
    sync_result: SyncResult | None
    post_sync_assessment: PostSyncAssessmentSummary | None = None


@dataclass(frozen=True)
class CisaKevSyncResult:
    """Scheduler decision and optional result for a targeted CISA KEV run."""

    decision: ScheduleDecision
    sync_result: SyncResult | None
    post_sync_assessment: PostSyncAssessmentSummary | None = None


@dataclass(frozen=True)
class NginxSecuritySyncResult:
    """Scheduler decision and optional result for one NGINX snapshot run."""

    decision: ScheduleDecision
    sync_result: SyncResult | None
    post_sync_assessment: PostSyncAssessmentSummary | None = None


@dataclass(frozen=True)
class UbuntuOvalSyncResult:
    """Scheduler decision and optional result for one Ubuntu OVAL run."""

    decision: ScheduleDecision
    sync_result: SyncResult | None
    post_sync_assessment: PostSyncAssessmentSummary | None = None


class NvdSourceNotRegisteredError(RuntimeError):
    """Raised when the NVD source is absent from the Source Registry."""


class CisaKevSourceNotRegisteredError(RuntimeError):
    """Raised when CISA KEV is absent from the Source Registry."""


class NginxSecuritySourceNotRegisteredError(RuntimeError):
    """Raised when NGINX Security is absent from the Source Registry."""


class UbuntuOvalSourceNotRegisteredError(RuntimeError):
    """Raised when the Ubuntu OVAL source is absent from the Source Registry."""


def create_cisa_kev_http_client(_settings: Settings) -> httpx.Client:
    """Create an unauthenticated CISA client; the composition root owns it."""
    return httpx.Client()


def create_nginx_security_http_client(_settings: Settings) -> httpx.Client:
    """Create an unauthenticated NGINX client owned by the composition root."""
    return httpx.Client()


def create_ubuntu_oval_http_client(_settings: Settings) -> httpx.Client:
    """Create an unauthenticated Ubuntu OVAL client owned by the composition root."""
    return httpx.Client()


def _run_source_sync(
    source_code: str,
    settings: Settings | None,
    *,
    collector_type,
    client_factory: Callable[[Settings], httpx.Client],
    not_registered_error: Type[RuntimeError],
) -> tuple[ScheduleDecision, SyncResult | None, PostSyncAssessmentSummary | None]:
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
                "ubuntu_oval_cve_resolute": "Ubuntu OVAL",
            }.get(source_code, source_code)
            raise not_registered_error(
                "{} source is not registered in the configured Source Registry.".format(
                    source_label
                )
            )

        # Terminal finalization clears the session, so capture the pre-run
        # session before the Sync Engine can move or finish it.
        pre_run_session = state.active_sync_session

        clock = SystemClock()
        scheduler = SyncScheduler(settings.sync_policy, clock)
        decision = scheduler.schedule([state])[0]
        if decision.action not in _RUNNABLE_ACTIONS:
            return decision, None, None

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

        post_sync_assessment = None
        if not sync_result.session_pending:
            post_sync_assessment = _run_post_sync_ubuntu_assessment(
                engine,
                source_code=source_code,
                session=pre_run_session,
                terminal_vulnerability_ids=sync_result.vulnerability_ids,
                prefilter_enabled=settings.assessment_prefilter_enabled,
            )
        return decision, sync_result, post_sync_assessment
    finally:
        engine.dispose()


def run_nvd_sync(settings: Settings | None = None) -> NvdSyncResult:
    """Schedule and run only NVD, owning its database and HTTP resources."""
    decision, sync_result, post_sync_assessment = _run_source_sync(
        "nvd",
        settings,
        collector_type=NvdCollector,
        client_factory=create_nvd_http_client,
        not_registered_error=NvdSourceNotRegisteredError,
    )
    return NvdSyncResult(
        decision=decision,
        sync_result=sync_result,
        post_sync_assessment=post_sync_assessment,
    )


def run_cisa_kev_sync(settings: Settings | None = None) -> CisaKevSyncResult:
    """Schedule and run only CISA KEV, owning its database and HTTP resources."""
    decision, sync_result, post_sync_assessment = _run_source_sync(
        "cisa_kev",
        settings,
        collector_type=CisaKevCollector,
        client_factory=create_cisa_kev_http_client,
        not_registered_error=CisaKevSourceNotRegisteredError,
    )
    return CisaKevSyncResult(
        decision=decision,
        sync_result=sync_result,
        post_sync_assessment=post_sync_assessment,
    )


def run_nginx_security_sync(
    settings: Settings | None = None,
) -> NginxSecuritySyncResult:
    """Schedule and run only NGINX Security, owning database and HTTP resources."""
    decision, sync_result, post_sync_assessment = _run_source_sync(
        "nginx_security",
        settings,
        collector_type=NginxSecurityCollector,
        client_factory=create_nginx_security_http_client,
        not_registered_error=NginxSecuritySourceNotRegisteredError,
    )
    return NginxSecuritySyncResult(
        decision=decision,
        sync_result=sync_result,
        post_sync_assessment=post_sync_assessment,
    )


def run_ubuntu_oval_sync(
    settings: Settings | None = None,
) -> UbuntuOvalSyncResult:
    """Schedule and run only the Ubuntu OVAL source, owning database resources."""
    decision, sync_result, post_sync_assessment = _run_source_sync(
        "ubuntu_oval_cve_resolute",
        settings,
        collector_type=UbuntuOvalCollector,
        client_factory=create_ubuntu_oval_http_client,
        not_registered_error=UbuntuOvalSourceNotRegisteredError,
    )
    return UbuntuOvalSyncResult(
        decision=decision,
        sync_result=sync_result,
        post_sync_assessment=post_sync_assessment,
    )


def _run_post_sync_ubuntu_assessment(
    engine,
    *,
    source_code: str,
    session,
    terminal_vulnerability_ids: tuple[int, ...],
    shadow_validator: ShadowAssessmentValidator | None = None,
    prefilter_enabled: bool = True,
    prefilter: AssessmentPrefilter | None = None,
) -> PostSyncAssessmentSummary:
    """Assess Ubuntu-correlated vulnerabilities correlated by a terminal sync.

    The phase is best-effort with respect to the sync result: phase-level
    errors are reported as ``assessment_phase_failed`` and never turn a
    successful synchronization into a failure. Individual Assessments own one
    ``BEGIN IMMEDIATE`` transaction each, so one failure rolls back only that
    vulnerability and the remaining candidates still run.

    With the prefilter flag enabled (the default), the conservative prefilter
    replaces the shadow for every candidate: eligible candidates skip the full
    Assessment with a read-only transaction released by explicit rollback,
    ineligible candidates continue through the normal full path, and the
    shadow never runs for any candidate in that mode. Ineligible candidates
    include ``validation_unavailable``, where the full Assessment decides and
    may persist a successor if it succeeds. With the flag explicitly disabled
    (``false``), Stage 2 shadow validation runs read-only inside each
    candidate's existing transaction and every candidate still executes the
    complete Assessment path. The two mechanisms never run for the same
    candidate. ``shadow_validator`` and ``prefilter`` exist for tests and
    benchmarks; production uses the real components.
    """
    try:
        inventory_snapshot_id = _latest_sealed_inventory_snapshot_id(engine)
        if inventory_snapshot_id is None:
            return PostSyncAssessmentSummary(
                status="skipped",
                reason_code="inventory_snapshot_missing",
            )

        vulnerability_ids = _post_sync_assessment_vulnerability_ids(
            engine,
            source_code=source_code,
            session=session,
            terminal_vulnerability_ids=terminal_vulnerability_ids,
        )

        if shadow_validator is None and not prefilter_enabled:
            shadow_validator = ShadowAssessmentValidator()
        if prefilter is None and prefilter_enabled:
            prefilter = AssessmentPrefilter()

        persisted = 0
        unchanged = 0
        skipped = 0
        prefilter_skipped = 0
        failed = 0
        shadow_outcomes: dict[str, int] = {}
        for vulnerability_id in vulnerability_ids:
            connection = engine.connect()
            try:
                connection.exec_driver_sql("BEGIN IMMEDIATE")
                shadow = None
                if prefilter_enabled:
                    prefilter_result = _prefilter_for_candidate(
                        prefilter,
                        connection,
                        vulnerability_id=vulnerability_id,
                        inventory_snapshot_id=inventory_snapshot_id,
                    )
                    if prefilter_result.eligible:
                        # A successful skip performed only reads; release the
                        # transaction with an explicit rollback. A rollback
                        # or transaction-release error never becomes a
                        # successful skip.
                        try:
                            connection.rollback()
                        except Exception:
                            failed += 1
                            logger.warning(
                                "Prefilter skip rollback failed for vulnerability "
                                "%d; counting the candidate as failed.",
                                vulnerability_id,
                            )
                            continue
                        prefilter_skipped += 1
                        _log_prefilter_skip(
                            prefilter_result,
                            vulnerability_id=vulnerability_id,
                            inventory_snapshot_id=inventory_snapshot_id,
                        )
                        continue
                    if (
                        prefilter_result.reason
                        == REASON_PREFILTER_VALIDATION_UNAVAILABLE
                    ):
                        logger.warning(
                            "Prefilter validation unavailable for vulnerability "
                            "%d (snapshot %d); the full Assessment decides the "
                            "candidate.",
                            vulnerability_id,
                            inventory_snapshot_id,
                        )
                else:
                    shadow = _shadow_validate_for_candidate(
                        shadow_validator,
                        connection,
                        vulnerability_id=vulnerability_id,
                        inventory_snapshot_id=inventory_snapshot_id,
                    )
                try:
                    result = _assess_ubuntu_vulnerability(
                        connection,
                        vulnerability_id=vulnerability_id,
                        cve_id=None,
                        inventory_snapshot_id=inventory_snapshot_id,
                    )
                    assessment_outcome = _ubuntu_assessment_outcome(result)
                    connection.commit()
                except Exception:
                    connection.rollback()
                    failed += 1
                    if not prefilter_enabled:
                        _record_shadow_outcome(
                            shadow_outcomes,
                            shadow,
                            vulnerability_id=vulnerability_id,
                            inventory_snapshot_id=inventory_snapshot_id,
                            assessment_outcome=ASSESSMENT_RESULT_ERROR,
                        )
                    continue
            finally:
                connection.close()

            if not prefilter_enabled:
                _record_shadow_outcome(
                    shadow_outcomes,
                    shadow,
                    vulnerability_id=vulnerability_id,
                    inventory_snapshot_id=inventory_snapshot_id,
                    assessment_outcome=assessment_outcome,
                )

            if result.persisted:
                persisted += 1
            elif result.skip_reason == "unchanged_input_fingerprint":
                unchanged += 1
            else:
                skipped += 1

        return PostSyncAssessmentSummary(
            status="completed",
            inventory_snapshot_id=inventory_snapshot_id,
            considered_vulnerabilities=len(vulnerability_ids),
            persisted_assessments=persisted,
            unchanged_assessments=unchanged,
            skipped_assessments=skipped,
            prefilter_skipped_assessments=prefilter_skipped,
            failed_assessments=failed,
            shadow_correct_skips=shadow_outcomes.get(
                SHADOW_OUTCOME_CORRECT_SKIP, 0
            ),
            shadow_correct_assessments=shadow_outcomes.get(
                SHADOW_OUTCOME_CORRECT_ASSESSMENT, 0
            ),
            shadow_conservative_misses=shadow_outcomes.get(
                SHADOW_OUTCOME_CONSERVATIVE_MISS, 0
            ),
            shadow_false_skips=shadow_outcomes.get(SHADOW_OUTCOME_FALSE_SKIP, 0),
            shadow_false_skip_inconsistencies=shadow_outcomes.get(
                SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT, 0
            ),
            shadow_assessment_errors_after_would_skip=shadow_outcomes.get(
                SHADOW_OUTCOME_ASSESSMENT_ERROR_AFTER_WOULD_SKIP, 0
            ),
            shadow_guard_skips=shadow_outcomes.get(
                SHADOW_OUTCOME_GUARD_NOT_COMPARABLE, 0
            ),
            shadow_assessment_failures=shadow_outcomes.get(
                SHADOW_OUTCOME_ASSESSMENT_FAILED, 0
            ),
        )
    except Exception:
        return PostSyncAssessmentSummary(
            status="failed",
            reason_code="assessment_phase_failed",
        )


def _prefilter_for_candidate(
    prefilter: AssessmentPrefilter,
    connection,
    *,
    vulnerability_id: int,
    inventory_snapshot_id: int,
) -> PrefilterResult:
    """Run the prefilter inside the candidate transaction; never raises.

    The production prefilter's contract is to never raise. This defensive
    wrapper fails closed to ineligible if an injected prefilter misbehaves,
    so prefilter diagnostics can never block or alter the Assessment.
    """
    try:
        return prefilter.evaluate(
            connection,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
        )
    except Exception:
        logger.warning(
            "Prefilter raised unexpectedly for vulnerability %d; failing "
            "closed to ineligible.",
            vulnerability_id,
        )
        return PrefilterResult(
            eligible=False,
            reason=REASON_PREFILTER_ERROR,
            details=(),
            chain_head_assessment_id=None,
            receipt_id=None,
            receipt_manifest_digest=None,
            stored_status=None,
            stored_reason_code=None,
            stored_summary=None,
            guard_applied=False,
            excluded_claims=0,
        )


def _log_prefilter_skip(
    result: PrefilterResult, *, vulnerability_id: int, inventory_snapshot_id: int
) -> None:
    """Debug-log one prefilter skip with identifiers and digests only.

    Never exposes Assessment payload content; the counters and this log are
    the entire prefilter audit surface (no separate audit record).
    """
    logger.debug(
        "Prefilter skip: vulnerability %d snapshot %d reuses Assessment %s "
        "(receipt %s, manifest digest %s).",
        vulnerability_id,
        inventory_snapshot_id,
        result.chain_head_assessment_id,
        result.receipt_id,
        result.receipt_manifest_digest,
    )


def _shadow_validate_for_candidate(
    shadow_validator,
    connection,
    *,
    vulnerability_id: int,
    inventory_snapshot_id: int,
) -> ShadowValidationResult:
    """Run shadow validation inside the candidate transaction; never raises.

    The production validator's contract is to never raise. This defensive
    wrapper fails closed to an Assessment decision if an injected validator
    misbehaves, so shadow diagnostics can never block or alter the Assessment.
    """
    try:
        return shadow_validator.validate(
            connection,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
        )
    except Exception:
        logger.warning(
            "Shadow validation raised unexpectedly for vulnerability %d; "
            "failing closed to an Assessment decision.",
            vulnerability_id,
        )
        return ShadowValidationResult(
            decision=SHADOW_DECISION_ASSESS_VALIDATION_ERROR,
            reasons=(REASON_SHADOW_VALIDATION_ERROR,),
            chain_head_assessment_id=None,
            receipt_id=None,
            receipt_manifest_digest=None,
            current_manifest_digest=None,
            semantics_match=None,
            changed_owners=(),
            validation_duration_ms=0.0,
        )


def _ubuntu_assessment_outcome(result: "UbuntuAssessmentResult") -> str | None:
    """Classify the full Assessment result for the shadow comparison.

    Returns ``None`` for an unknown skip reason: an unrecognized outcome is
    never classified into a shadow category.
    """
    if result.persisted:
        return ASSESSMENT_RESULT_PERSISTED
    if result.skip_reason == "unchanged_input_fingerprint":
        return ASSESSMENT_RESULT_UNCHANGED
    if result.skip_reason == "inventory_distribution_not_supported":
        return ASSESSMENT_RESULT_GUARD_SKIPPED
    return None


def _record_shadow_outcome(
    shadow_outcomes: dict[str, int],
    shadow: ShadowValidationResult,
    *,
    vulnerability_id: int,
    inventory_snapshot_id: int,
    assessment_outcome: str | None,
) -> None:
    """Count and warning-log one shadow comparison; diagnostics never raise.

    ``assessment_outcome`` of ``None`` (unknown skip reason) records nothing
    rather than guessing a category.
    """
    if assessment_outcome is None:
        return
    try:
        comparison = classify_shadow_outcome(shadow.decision, assessment_outcome)
        shadow_outcomes[comparison] = shadow_outcomes.get(comparison, 0) + 1
        diagnostics = build_shadow_candidate_diagnostics(
            shadow,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
            comparison=comparison,
        )
        _log_shadow_finding(diagnostics)
    except Exception:
        # Shadow diagnostics must never alter Assessment results.
        logger.warning(
            "Shadow diagnostics could not be recorded for vulnerability %d.",
            vulnerability_id,
        )


def _log_shadow_finding(diagnostics: ShadowCandidateDiagnostics) -> None:
    """Warning-log the critical and review shadow findings only."""
    if diagnostics.comparison == SHADOW_OUTCOME_FALSE_SKIP:
        logger.warning(
            "Shadow validation false skip (critical): vulnerability %d "
            "snapshot %d predicted WOULD_SKIP_UNCHANGED (receipt %s) but the "
            "full Assessment persisted a new Assessment.",
            diagnostics.vulnerability_id,
            diagnostics.inventory_snapshot_id,
            diagnostics.receipt_id,
        )
    elif diagnostics.comparison == SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT:
        logger.warning(
            "Shadow validation false skip (critical): vulnerability %d "
            "snapshot %d predicted WOULD_SKIP_UNCHANGED (receipt %s) but the "
            "full Assessment returned a distribution guard skip that "
            "contradicts the validated receipt.",
            diagnostics.vulnerability_id,
            diagnostics.inventory_snapshot_id,
            diagnostics.receipt_id,
        )
    elif diagnostics.comparison == (
        SHADOW_OUTCOME_ASSESSMENT_ERROR_AFTER_WOULD_SKIP
    ):
        logger.warning(
            "Assessment error after WOULD_SKIP_UNCHANGED prediction: "
            "vulnerability %d snapshot %d predicted unchanged (receipt %s) "
            "but the full Assessment failed. The failure does not by itself "
            "prove shadow validation was incorrect.",
            diagnostics.vulnerability_id,
            diagnostics.inventory_snapshot_id,
            diagnostics.receipt_id,
        )


def _latest_sealed_inventory_snapshot_id(engine) -> int | None:
    with engine.connect() as connection:
        return connection.execute(
            select(InventorySnapshot.id)
            .join(
                InventorySnapshotSeal,
                InventorySnapshotSeal.snapshot_id == InventorySnapshot.id,
            )
            .order_by(InventorySnapshot.id.desc())
            .limit(1)
        ).scalar_one_or_none()


def _post_sync_assessment_vulnerability_ids(
    engine,
    *,
    source_code: str,
    session,
    terminal_vulnerability_ids: tuple[int, ...],
) -> tuple[int, ...]:
    candidates = set(terminal_vulnerability_ids)
    with engine.connect() as connection:
        source_id = connection.execute(
            select(Source.id).where(Source.code == source_code)
        ).scalar_one_or_none()
        if source_id is not None and session is not None:
            rows = connection.execute(
                select(VulnerabilitySourceRecord.vulnerability_id)
                .join(
                    SourceRecord,
                    SourceRecord.id == VulnerabilitySourceRecord.source_record_id,
                )
                .where(
                    SourceRecord.source_id == source_id,
                    VulnerabilitySourceRecord.created_at
                    >= _post_sync_session_cutoff(session.created_at),
                )
                .distinct()
            ).scalars()
            candidates.update(rows)
        if not candidates:
            return ()

        ubuntu_source_id = connection.execute(
            select(Source.id).where(Source.code == UBUNTU_OVAL_SOURCE_CODE)
        ).scalar_one_or_none()
        if ubuntu_source_id is None:
            return ()
        ubuntu_vulnerability_ids = set(
            connection.execute(
                select(VulnerabilitySourceRecord.vulnerability_id)
                .join(
                    SourceRecord,
                    SourceRecord.id == VulnerabilitySourceRecord.source_record_id,
                )
                .where(SourceRecord.source_id == ubuntu_source_id)
                .distinct()
            ).scalars()
        )
    return tuple(sorted(candidates & ubuntu_vulnerability_ids))


def _post_sync_session_cutoff(created_at: datetime) -> str:
    return created_at.astimezone(timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


class UbuntuAssessmentError(RuntimeError):
    """The Ubuntu-scope assessment cannot run against the current state."""


@dataclass(frozen=True)
class UbuntuAssessmentResult:
    """Outcome of one Ubuntu-scope assessment run.

    ``status``/``reason_code`` carry the persisted (post-guard) values; for a
    run skipped before evaluation (for example an unsupported Inventory
    distribution) they are ``None`` and ``skip_reason`` explains the skip.
    ``aggregation`` is the original in-memory aggregation result, retained for
    diagnostics; the persisted decision trace carries its compact projection.
    """

    vulnerability_id: int
    cve_id: str | None
    inventory_snapshot_id: int
    status: str | None
    reason_code: str | None
    guard_applied: bool
    excluded_claims: int
    assessment_id: int | None
    persisted: bool
    skipped: bool
    skip_reason: str | None
    aggregation: AssessmentEvaluationResult | None


_UBUNTU_ASSESSMENT_CHANNEL = "telegram"


def run_ubuntu_assessment(
    settings: Settings | None = None,
    *,
    vulnerability_id: int | None = None,
    cve_id: str | None = None,
    inventory_snapshot_id: int | None = None,
) -> UbuntuAssessmentResult:
    """Assess one vulnerability against the Inventory in the Ubuntu scope.

    Exactly one of ``vulnerability_id`` or ``cve_id`` is required. Ubuntu OVAL
    Claims are ecosystem-scoped to ``ubuntu:26.04`` and product-scoped to the
    Inventory-supported nginx package; NVD Claims are selected without an
    ecosystem filter but product-scoped the same way, and contribute only as
    CONTEXTUAL_EVIDENCE. Assessment and Outbox append share one caller-owned
    physical SQLite transaction.
    """
    settings = Settings.from_env() if settings is None else settings
    if not isinstance(settings, Settings):
        raise TypeError("settings must be a Settings instance or None.")
    if (vulnerability_id is None) == (cve_id is None):
        raise ValueError(
            "exactly one of vulnerability_id or cve_id is required."
        )
    if vulnerability_id is not None and (
        type(vulnerability_id) is not int or vulnerability_id <= 0
    ):
        raise ValueError("vulnerability_id must be a positive integer or None.")
    if cve_id is not None and (not isinstance(cve_id, str) or not cve_id.strip()):
        raise ValueError("cve_id must be non-empty text or None.")
    if inventory_snapshot_id is not None and (
        type(inventory_snapshot_id) is not int or inventory_snapshot_id <= 0
    ):
        raise ValueError("inventory_snapshot_id must be a positive integer or None.")
    if cve_id is not None:
        cve_id = cve_id.strip()

    database_path = settings.database_path.expanduser()
    if not database_path.is_file():
        raise FileNotFoundError(
            "Configured Security Agent database does not exist: {}".format(
                database_path
            )
        )

    engine = create_sqlite_engine(database_path)
    try:
        connection = engine.connect()
        try:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                result = _assess_ubuntu_vulnerability(
                    connection,
                    vulnerability_id=vulnerability_id,
                    cve_id=cve_id,
                    inventory_snapshot_id=inventory_snapshot_id,
                )
            except BaseException:
                connection.rollback()
                raise
            connection.commit()
            return result
        finally:
            connection.close()
    finally:
        engine.dispose()


def _assess_ubuntu_vulnerability(
    connection,
    *,
    vulnerability_id: int | None,
    cve_id: str | None,
    inventory_snapshot_id: int | None,
) -> UbuntuAssessmentResult:
    vulnerability_id = _resolve_ubuntu_assessment_vulnerability(
        connection, vulnerability_id=vulnerability_id, cve_id=cve_id
    )
    if cve_id is None:
        cve_id = _lookup_cve_id(connection, vulnerability_id)
    inventory_snapshot_id, sealed_at = _resolve_ubuntu_assessment_snapshot(
        connection, inventory_snapshot_id=inventory_snapshot_id
    )

    expectations = AssessmentPolicyMaterializer().materialize(
        connection,
        vulnerability_id=vulnerability_id,
        policy=PRODUCTION_ASSESSMENT_POLICY,
    )
    if not expectations:
        raise UbuntuAssessmentError(
            "Vulnerability {} has no correlated source records.".format(
                vulnerability_id
            )
        )

    selection_results = tuple(
        ClaimSelectionPolicy().select(
            connection,
            vulnerability_id=vulnerability_id,
            extractor_code=extractor_code,
            extractor_version=extractor_version,
            ecosystem=_selection_ecosystem(extractor_code, extractor_version),
            product_names=_selection_product_names(extractor_code, extractor_version),
            alias_rules=_selection_alias_rules(extractor_code, extractor_version),
        )
        for extractor_code, extractor_version in sorted(
            {
                (item.extractor_code, item.extractor_version)
                for item in expectations
                if item.applicability is ExtractorApplicability.APPLICABLE
            }
        )
    )
    coverage = build_selection_coverage(
        vulnerability_id=vulnerability_id,
        assessment_policy_version=PRODUCTION_POLICY_VERSION,
        expectations=expectations,
        selection_results=selection_results,
    )

    components = InventorySnapshotLoader(
        version_schemes=PRODUCTION_INVENTORY_VERSION_SCHEMES
    ).load(connection, inventory_snapshot_id=inventory_snapshot_id)
    os_component = next(
        item for item in components if item.ref.component_type == "operating_system"
    )
    nginx_component = next(
        item for item in components if item.ref.component_type == "nginx"
    )

    distribution_name = (os_component.identity.distribution_name or "").strip().casefold()
    distribution_version = (
        os_component.distribution_version.value.strip()
        if os_component.distribution_version is not None
        else ""
    )
    if distribution_name != EXPECTED_OS_DISTRIBUTION_NAME.strip().casefold() or (
        distribution_version != EXPECTED_OS_DISTRIBUTION_VERSION
    ):
        return UbuntuAssessmentResult(
            vulnerability_id=vulnerability_id,
            cve_id=cve_id,
            inventory_snapshot_id=inventory_snapshot_id,
            status=None,
            reason_code=None,
            guard_applied=False,
            excluded_claims=0,
            assessment_id=None,
            persisted=False,
            skipped=True,
            skip_reason="inventory_distribution_not_supported",
            aggregation=None,
        )

    prepared = ClaimContextPreparer(
        applicability_evaluator=ClaimApplicabilityEvaluator(
            create_production_product_matcher(),
            create_production_version_comparator_registry(),
        ),
        assessment_policy=PRODUCTION_ASSESSMENT_POLICY,
        version_interpretation_policy=PRODUCTION_VERSION_INTERPRETATION_POLICY,
    ).prepare(
        selection_coverage=coverage,
        components=(nginx_component,),
        version_sources=_version_sources(coverage, nginx_component.ref),
    )
    prepared_by_claim = {item.selected_claim.claim_id: item for item in prepared}

    producer = ConditionContextProducer(assessment_policy=PRODUCTION_ASSESSMENT_POLICY)
    claim_results = []
    for entry in coverage.entries:
        if entry.selection_status is not SelectionCoverageStatus.SELECTED:
            continue
        expectation = entry.expectation
        declaration = PRODUCTION_ASSESSMENT_POLICY.declaration_for(
            expectation.source_code,
            expectation.extractor_code,
            expectation.extractor_version,
        )
        if declaration is None:
            # Unreachable: every applicable pair carries a policy declaration.
            # Fail closed instead of silently mis-evaluating.
            raise UbuntuAssessmentError(
                "Coverage entry for source/extractor {!r}/{} has selected "
                "Claims without a policy declaration.".format(
                    expectation.source_code, expectation.extractor_code
                )
            )
        for selected in entry.selected_claims:
            prepared_item = prepared_by_claim[selected.claim_id]
            provenance = ClaimConditionProvenance(
                claim_id=selected.claim_id,
                component_id=nginx_component.ref.component_id,
                component_type=nginx_component.ref.component_type,
                is_virtual=nginx_component.ref.is_virtual,
                vulnerability_id=vulnerability_id,
                source_record_id=selected.source_record_id,
                source_record_revision_id=selected.source_record_revision_id,
                extraction_id=selected.extraction_id,
            )
            if declaration.structure is ConditionStructure.CONDITION_FREE:
                context = producer.produce(
                    declaration=declaration,
                    source_code=expectation.source_code,
                    extractor_code=expectation.extractor_code,
                    extractor_version=expectation.extractor_version,
                    provenance=provenance,
                    policy_version=PRODUCTION_POLICY_VERSION,
                )
            elif _is_nvd_pair(
                expectation.source_code,
                expectation.extractor_code,
                expectation.extractor_version,
            ):
                # Condition-tree evaluation is deliberately deferred: NVD
                # Claims are contextual evidence and cannot reach the verdict.
                # Mint the same leaf-less SOURCE_TREE shape the evaluator uses
                # for unmatched Claims, with an explicit "not performed"
                # reason; a leaf-less context fails closed if applicability
                # ever becomes TRUE.
                context = _deferred_source_tree_context(provenance=provenance)
            else:
                # Fail closed instead of silently mis-evaluating a source-tree
                # pair that this runner does not evaluate.
                raise UbuntuAssessmentError(
                    "Coverage entry for source/extractor {!r}/{} has selected "
                    "Claims, but the scoped Ubuntu runner only evaluates "
                    "CONDITION_FREE pairs and NVD source-tree pairs.".format(
                        expectation.source_code, expectation.extractor_code
                    )
                )
            claim_results.append(
                ClaimEvaluator().evaluate(
                    ClaimEvaluationInput(
                        applicability=prepared_item.applicability,
                        condition_context=context,
                        source_context=prepared_item.source_context,
                    )
                )
            )

    product_inputs = ProductEvaluationPreparer().prepare(
        selection_coverage=coverage,
        assessment_policy_version=PRODUCTION_POLICY_VERSION,
        prepared_contexts=prepared,
        claim_results=claim_results,
    )
    product_results = tuple(
        ProductEvaluator(PRODUCTION_VERSION_SCOPE_COMPATIBILITY_REGISTRY).evaluate(
            item
        )
        for item in product_inputs
    )
    aggregation = AssessmentAggregator().aggregate(
        AssessmentAggregationInput(
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
            product_results=product_results,
            claim_selection_results=selection_results,
            selection_coverage=coverage,
        )
    )

    record_facts = _ubuntu_record_facts(
        connection,
        vulnerability_id=vulnerability_id,
        expectations=expectations,
        selection_results=selection_results,
    )

    chain_head = _resolve_assessment_chain_head(
        connection,
        vulnerability_id=vulnerability_id,
        inventory_snapshot_id=inventory_snapshot_id,
    )
    draft_result = build_ubuntu_assessment_draft(
        aggregation=aggregation,
        component_ref=nginx_component.ref,
        component_presence=nginx_component.presence,
        record_facts=record_facts,
        scope=UbuntuAssessmentScope(
            ecosystem=UBUNTU_ASSESSMENT_ECOSYSTEM,
            product_names=UBUNTU_SUPPORTED_PRODUCT_NAMES,
            ubuntu_source_code=UBUNTU_OVAL_SOURCE_CODE,
            selection_alias_rule_ids=tuple(
                rule.rule_id for rule in PRODUCTION_SELECTION_ALIAS_RULES
            ),
            selection_alias_ruleset_version=SELECTION_ALIAS_RULESET_VERSION,
        ),
        policy_version=PRODUCTION_POLICY_VERSION,
        engine_version=__version__,
        evaluated_at=datetime.now(timezone.utc),
        supersedes_assessment_id=chain_head,
    )

    prepared_fingerprint = None
    if chain_head is not None:
        prepared_fingerprint = AssessmentFingerprintService().prepare_for_draft(
            connection, draft_result.draft, InputContentHasher()
        )
        if _reuse_gate_allows_skip(
            connection,
            chain_head=chain_head,
            draft_result=draft_result,
            fingerprint=prepared_fingerprint.fingerprint,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
        ):
            return UbuntuAssessmentResult(
                vulnerability_id=vulnerability_id,
                cve_id=cve_id,
                inventory_snapshot_id=inventory_snapshot_id,
                status=draft_result.draft.assessment.status,
                reason_code=draft_result.draft.assessment.reason_code,
                guard_applied=draft_result.guard_applied,
                excluded_claims=draft_result.excluded_claims,
                assessment_id=chain_head,
                persisted=False,
                skipped=True,
                skip_reason="unchanged_input_fingerprint",
                aggregation=aggregation,
            )

    # No chain head, or the reuse contract failed: persist a successor with a
    # new receipt in the same caller-owned transaction. A missing, stale or
    # invalid receipt persists a successor even when the fingerprint and the
    # decision content match, because a receipt under the current semantics
    # identity requires a new immutable Assessment row.

    persisted = AssessmentNotificationIntegration().persist(
        connection,
        draft_result.draft,
        channel=_UBUNTU_ASSESSMENT_CHANNEL,
        cve_id=cve_id,
        source=UBUNTU_OVAL_SOURCE_CODE,
        inventory_snapshot_at=sealed_at,
        prepared_fingerprint=prepared_fingerprint,
    )
    return UbuntuAssessmentResult(
        vulnerability_id=vulnerability_id,
        cve_id=cve_id,
        inventory_snapshot_id=inventory_snapshot_id,
        status=draft_result.draft.assessment.status,
        reason_code=draft_result.draft.assessment.reason_code,
        guard_applied=draft_result.guard_applied,
        excluded_claims=draft_result.excluded_claims,
        assessment_id=persisted.assessment.assessment_id,
        persisted=True,
        skipped=False,
        skip_reason=None,
        aggregation=aggregation,
    )


def _is_nvd_pair(source_code: str, extractor_code: str, extractor_version: str) -> bool:
    return (
        source_code == NVD_SOURCE_CODE
        and extractor_code == NVD_EXTRACTOR_CODE
        and extractor_version == NVD_EXTRACTOR_VERSION
    )


def _selection_ecosystem(extractor_code: str, extractor_version: str) -> str | None:
    # NVD Claims carry no ecosystem: they must be selected without a release
    # filter and are bounded by product scope instead.
    if _is_nvd_pair(NVD_SOURCE_CODE, extractor_code, extractor_version):
        return None
    return UBUNTU_ASSESSMENT_ECOSYSTEM


def _selection_product_names(
    extractor_code: str, extractor_version: str
) -> frozenset[str] | None:
    if _is_nvd_pair(NVD_SOURCE_CODE, extractor_code, extractor_version):
        return NVD_SUPPORTED_PRODUCT_NAMES
    if extractor_code == UBUNTU_OVAL_EXTRACTOR_CODE:
        return UBUNTU_SUPPORTED_PRODUCT_NAMES
    return None


def _selection_alias_rules(extractor_code: str, extractor_version: str):
    # Alias matching additionally checks the record's actual source code, so
    # a non-NVD source record reusing the extractor pair cannot inherit the
    # NVD alias.
    if _is_nvd_pair(NVD_SOURCE_CODE, extractor_code, extractor_version):
        return PRODUCTION_SELECTION_ALIAS_RULES
    return ()


def _version_sources(
    coverage: SelectionCoverage, component_ref: InventoryComponentRef
) -> dict[tuple[int, InventoryComponentRef], InventoryVersionSource | None]:
    # NVD Claims are contextual evidence and never compared against the
    # Inventory version, so their version source is explicitly absent.
    version_sources = {}
    for entry in coverage.entries:
        expectation = entry.expectation
        source = (
            None
            if _is_nvd_pair(
                expectation.source_code,
                expectation.extractor_code,
                expectation.extractor_version,
            )
            else InventoryVersionSource.PACKAGE
        )
        for selected in entry.selected_claims:
            version_sources[(selected.claim_id, component_ref)] = source
    return version_sources


def _deferred_source_tree_context(
    *, provenance: ClaimConditionProvenance
) -> ClaimConditionContextResult:
    """Mint the fail-closed placeholder used while NVD tree wiring is deferred.

    NVD Claims are CONTEXTUAL_EVIDENCE: their own applicability already has to
    be TRUE before the condition tree matters, and today it cannot be (the
    selection alias does not add an NVD ProductMatcher alias rule). The
    leaf-less shape keeps the strict ``SOURCE_TREE`` invariants and yields
    ``claim_condition_leaf_missing`` if a future applicability change ever
    reaches the condition gate.
    """
    return ClaimConditionContextResult(
        claim_id=provenance.claim_id,
        component_id=provenance.component_id,
        component_type=provenance.component_type,
        is_virtual=provenance.is_virtual,
        vulnerability_id=provenance.vulnerability_id,
        source_record_id=provenance.source_record_id,
        source_record_revision_id=provenance.source_record_revision_id,
        extraction_id=provenance.extraction_id,
        configuration_index=None,
        leaf_result=None,
        leaf_truth=ConditionTruth.UNKNOWN,
        configuration_truth=ConditionTruth.UNKNOWN,
        claim_context_truth=ConditionTruth.UNKNOWN,
        completeness=ExpressionCompleteness.UNKNOWN,
        reason_code="condition_tree_evaluation_not_performed",
        explanation=(
            "NVD condition-tree evaluation is deferred; the Claim is "
            "contextual evidence and cannot cast a verdict vote."
        ),
        structure=ConditionStructure.SOURCE_TREE,
        declaration=None,
    )


def _resolve_ubuntu_assessment_vulnerability(
    connection, *, vulnerability_id: int | None, cve_id: str | None
) -> int:
    if vulnerability_id is not None:
        exists = connection.execute(
            select(Vulnerability.id).where(Vulnerability.id == vulnerability_id)
        ).scalar_one_or_none()
        if exists is None:
            raise UbuntuAssessmentError(
                "Vulnerability {} does not exist.".format(vulnerability_id)
            )
        return vulnerability_id
    matched = connection.execute(
        select(VulnerabilityIdentifier.vulnerability_id)
        .where(
            VulnerabilityIdentifier.namespace == "cve",
            VulnerabilityIdentifier.value == cve_id,
        )
        .order_by(VulnerabilityIdentifier.id)
        .limit(1)
    ).scalar_one_or_none()
    if matched is None:
        raise UbuntuAssessmentError(
            "No vulnerability is correlated to {}.".format(cve_id)
        )
    return matched


def _lookup_cve_id(connection, vulnerability_id: int) -> str | None:
    return connection.execute(
        select(VulnerabilityIdentifier.value)
        .where(
            VulnerabilityIdentifier.vulnerability_id == vulnerability_id,
            VulnerabilityIdentifier.namespace == "cve",
        )
        .order_by(VulnerabilityIdentifier.id)
        .limit(1)
    ).scalar_one_or_none()


def _resolve_ubuntu_assessment_snapshot(connection, *, inventory_snapshot_id):
    if inventory_snapshot_id is not None:
        sealed_at = connection.execute(
            select(InventorySnapshotSeal.sealed_at).where(
                InventorySnapshotSeal.snapshot_id == inventory_snapshot_id
            )
        ).scalar_one_or_none()
        if sealed_at is None:
            raise UbuntuAssessmentError(
                "Inventory snapshot {} does not exist or is not sealed.".format(
                    inventory_snapshot_id
                )
            )
        return inventory_snapshot_id, sealed_at
    latest = connection.execute(
        select(InventorySnapshot.id)
        .join(
            InventorySnapshotSeal,
            InventorySnapshotSeal.snapshot_id == InventorySnapshot.id,
        )
        .order_by(InventorySnapshot.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    if latest is None:
        raise UbuntuAssessmentError(
            "No sealed Inventory snapshot exists; set and seal an Inventory "
            "snapshot first."
        )
    sealed_at = connection.execute(
        select(InventorySnapshotSeal.sealed_at).where(
            InventorySnapshotSeal.snapshot_id == latest
        )
    ).scalar_one()
    return latest, sealed_at


def _ubuntu_record_facts(
    connection, *, vulnerability_id: int, expectations, selection_results
):
    # The correlation stage persists one evidence row per source record
    # revision, so resolve the row matching the record's latest revision
    # (the revision the materializer and selection evaluate).
    correlation_by_record_revision: dict[tuple[int, int], int] = {}
    rows = connection.execute(
        select(
            VulnerabilitySourceRecord.id,
            VulnerabilitySourceRecord.source_record_id,
            VulnerabilitySourceRecord.source_record_revision_id,
        ).where(VulnerabilitySourceRecord.vulnerability_id == vulnerability_id)
    ).all()
    for row in rows:
        key = (row.source_record_id, row.source_record_revision_id)
        current = correlation_by_record_revision.get(key)
        if current is None or row.id < current:
            correlation_by_record_revision[key] = row.id

    extraction_ids = {
        record.selected_extraction_id
        for result in selection_results
        for record in result.source_records
        if record.selected_extraction_id is not None
    }
    claims_count_by_extraction: dict[int, int] = {}
    if extraction_ids:
        extraction_rows = connection.execute(
            select(
                AffectedProductExtraction.id,
                AffectedProductExtraction.claims_count,
            ).where(AffectedProductExtraction.id.in_(sorted(extraction_ids)))
        ).all()
        claims_count_by_extraction = {row.id: row.claims_count for row in extraction_rows}

    selection_by_pair = {
        (result.extractor_code, result.extractor_version): result
        for result in selection_results
    }

    facts = []
    for expectation in expectations:
        record_id = expectation.source_record_id
        correlation_id = correlation_by_record_revision.get(
            (record_id, expectation.latest_revision_id)
        )
        if correlation_id is None:
            raise UbuntuAssessmentError(
                "Correlation row is missing for source record {} at revision {}.".format(
                    record_id, expectation.latest_revision_id
                )
            )
        extraction_id = None
        stored_claims = None
        selected_claim_ids: tuple[int, ...] = ()
        if expectation.applicability is ExtractorApplicability.APPLICABLE:
            result = selection_by_pair.get(
                (expectation.extractor_code, expectation.extractor_version)
            )
            if result is not None:
                record_result = next(
                    (
                        record
                        for record in result.source_records
                        if record.source_record_id == record_id
                    ),
                    None,
                )
                if (
                    record_result is not None
                    and record_result.selected_extraction_id is not None
                ):
                    extraction_id = record_result.selected_extraction_id
                    stored_claims = claims_count_by_extraction.get(extraction_id)
                    selected_claim_ids = tuple(
                        claim.claim_id for claim in record_result.selected_claims
                    )
        facts.append(
            UbuntuAssessmentRecordFacts(
                source_record_id=record_id,
                source_code=expectation.source_code,
                source_record_revision_id=expectation.latest_revision_id,
                vulnerability_source_record_id=correlation_id,
                selected_extraction_id=extraction_id,
                stored_claims=stored_claims,
                selected_claim_ids=selected_claim_ids,
            )
        )
    return tuple(facts)


_REUSE_GATE_VALIDATOR = StoredResultIntegrityValidator()


def _reuse_gate_allows_skip(
    connection,
    *,
    chain_head: int,
    draft_result,
    fingerprint: str,
    vulnerability_id: int,
    inventory_snapshot_id: int,
) -> bool:
    """Decide reuse vs successor refresh for an existing chain head.

    Reuse requires every requirement of the reuse contract: a structurally
    valid receipt with the current semantics identity, unchanged dependency
    state, a valid stored result, a matching fresh input fingerprint and
    matching fresh decision content. Anything else (missing, stale or invalid
    receipt, integrity failure, differing draft) persists a successor with a
    new receipt; a matching fingerprint alone never authorizes reuse.

    An operational integrity failure (database error, unclearable scope,
    inactive transaction) raises :class:`~security_agent.assessment.stored_result_integrity.StoredResultIntegrityError`:
    the caller rolls back and the candidate fails. Infrastructure faults are
    never converted into a successor, so they cannot be masked as a state
    change.
    """
    table = Assessment.__table__
    row = connection.execute(
        select(table).where(table.c.id == chain_head)
    ).mappings().one_or_none()
    if row is None:
        # Defensive: chain rows are Assessment rows; an unreadable head can
        # never authorize reuse.
        return False
    integrity = _REUSE_GATE_VALIDATOR.validate(
        connection,
        assessment=row,
        vulnerability_id=vulnerability_id,
        inventory_snapshot_id=inventory_snapshot_id,
        check_snapshot_currency=False,
    )
    if not integrity.valid:
        return False

    stored = draft_result.draft.assessment
    if str(row["input_fingerprint"]) != fingerprint:
        return False
    if str(row["status"]) != stored.status:
        return False
    if str(row["reason_code"]) != stored.reason_code:
        return False
    if str(row["summary"]) != stored.summary:
        return False
    # Volatile wall-clock fields live outside the decision trace; comparing
    # the canonical projections of both traces keeps the comparison stable.
    stored_trace = CanonicalJSON.dumps(CanonicalJSON.normalize(row["decision_trace"]))
    fresh_trace = CanonicalJSON.dumps(
        CanonicalJSON.normalize(stored.decision_trace)
    )
    return stored_trace == fresh_trace


def _resolve_assessment_chain_head(
    connection, *, vulnerability_id: int, inventory_snapshot_id: int
) -> int | None:
    """Resolve the scope's Assessment chain through the canonical resolver.

    Returns the chain head, ``None`` for an empty scope, and raises for any
    invalid chain: the runner never proceeds on a malformed, rootless,
    branching, cyclic or disconnected graph (the caller rolls back).
    """
    resolution = resolve_chain(
        load_chain_rows(
            connection,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
        )
    )
    if resolution.status == CHAIN_STATUS_EMPTY:
        return None
    if resolution.status == CHAIN_STATUS_INVALID:
        raise UbuntuAssessmentError(
            "Assessment chain is invalid for vulnerability {} and snapshot {} "
            "({}).".format(
                vulnerability_id, inventory_snapshot_id, resolution.reason
            )
        )
    return resolution.head_assessment_id


__all__ = [
    "NvdSourceNotRegisteredError",
    "NvdSyncResult",
    "CisaKevSourceNotRegisteredError",
    "CisaKevSyncResult",
    "NginxSecuritySourceNotRegisteredError",
    "NginxSecuritySyncResult",
    "PostSyncAssessmentSummary",
    "UbuntuOvalSourceNotRegisteredError",
    "UbuntuOvalSyncResult",
    "UbuntuAssessmentError",
    "UbuntuAssessmentResult",
    "create_cisa_kev_http_client",
    "create_nginx_security_http_client",
    "create_ubuntu_oval_http_client",
    "run_cisa_kev_sync",
    "run_nginx_security_sync",
    "run_nvd_sync",
    "run_ubuntu_oval_sync",
    "run_ubuntu_assessment",
]
