"""Application composition for a targeted NVD synchronization run."""

from dataclasses import dataclass
from datetime import datetime, timezone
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
from security_agent.assessment.claim_context_preparation import ClaimContextPreparer
from security_agent.assessment.claim_evaluation import (
    ClaimApplicabilityEvaluator,
    ClaimEvaluationInput,
    ClaimEvaluator,
    InventoryVersionSource,
)
from security_agent.assessment.claim_selection import ClaimSelectionPolicy
from security_agent.assessment.condition_evaluation import (
    ClaimConditionProvenance,
    ConditionContextProducer,
    ConditionStructure,
)
from security_agent.assessment.fingerprint import AssessmentFingerprintService
from security_agent.assessment.hashing import InputContentHasher
from security_agent.assessment.inventory_snapshot_loader import InventorySnapshotLoader
from security_agent.assessment.product_evaluation import ProductEvaluator
from security_agent.assessment.product_evaluation_preparation import (
    ProductEvaluationPreparer,
)
from security_agent.assessment.production_policy import (
    EXPECTED_OS_DISTRIBUTION_NAME,
    EXPECTED_OS_DISTRIBUTION_VERSION,
    PRODUCTION_ASSESSMENT_POLICY,
    PRODUCTION_INVENTORY_VERSION_SCHEMES,
    PRODUCTION_POLICY_VERSION,
    PRODUCTION_VERSION_INTERPRETATION_POLICY,
    UBUNTU_ASSESSMENT_ECOSYSTEM,
    UBUNTU_OVAL_EXTRACTOR_CODE,
    UBUNTU_OVAL_SOURCE_CODE,
    UBUNTU_SUPPORTED_PRODUCT_NAMES,
    create_production_product_matcher,
    create_production_version_comparator_registry,
)
from security_agent.assessment.selection_coverage import (
    ExtractorApplicability,
    SelectionCoverageStatus,
    build_selection_coverage,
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
from security_agent.vulnerability.models import (
    AffectedProductExtraction,
    Assessment,
    Vulnerability,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)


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


@dataclass(frozen=True)
class UbuntuOvalSyncResult:
    """Scheduler decision and optional result for one Ubuntu OVAL run."""

    decision: ScheduleDecision
    sync_result: SyncResult | None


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
                "ubuntu_oval_cve_resolute": "Ubuntu OVAL",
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


def run_ubuntu_oval_sync(
    settings: Settings | None = None,
) -> UbuntuOvalSyncResult:
    """Schedule and run only the Ubuntu OVAL source, owning database resources."""
    decision, sync_result = _run_source_sync(
        "ubuntu_oval_cve_resolute",
        settings,
        collector_type=UbuntuOvalCollector,
        client_factory=create_ubuntu_oval_http_client,
        not_registered_error=UbuntuOvalSourceNotRegisteredError,
    )
    return UbuntuOvalSyncResult(decision=decision, sync_result=sync_result)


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

    Exactly one of ``vulnerability_id`` or ``cve_id`` is required. The run is
    ecosystem-scoped to ``ubuntu:26.04`` on every extractor pair and
    product-scoped to the Inventory-supported nginx package, per the approved
    Ubuntu Assessment design. Assessment and Outbox append share one
    caller-owned physical SQLite transaction.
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
            ecosystem=UBUNTU_ASSESSMENT_ECOSYSTEM,
            product_names=(
                UBUNTU_SUPPORTED_PRODUCT_NAMES
                if extractor_code == UBUNTU_OVAL_EXTRACTOR_CODE
                else None
            ),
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
        version_sources={
            (claim.claim_id, nginx_component.ref): InventoryVersionSource.PACKAGE
            for claim in coverage.selected_claims
        },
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
        if declaration is None or declaration.structure is not ConditionStructure.CONDITION_FREE:
            # Unreachable under the production ecosystem scope: only the
            # Ubuntu pair (CONDITION_FREE) can hold Claims, because every
            # other pair's ecosystem-less Claims are filtered out. Fail
            # closed instead of silently mis-evaluating.
            raise UbuntuAssessmentError(
                "Coverage entry for source/extractor {!r}/{} has selected "
                "Claims, but the scoped Ubuntu runner only evaluates "
                "CONDITION_FREE pairs.".format(
                    expectation.source_code, expectation.extractor_code
                )
            )
        for selected in entry.selected_claims:
            prepared_item = prepared_by_claim[selected.claim_id]
            context = producer.produce(
                declaration=declaration,
                source_code=expectation.source_code,
                extractor_code=expectation.extractor_code,
                extractor_version=expectation.extractor_version,
                provenance=ClaimConditionProvenance(
                    claim_id=selected.claim_id,
                    component_id=nginx_component.ref.component_id,
                    component_type=nginx_component.ref.component_type,
                    is_virtual=nginx_component.ref.is_virtual,
                    vulnerability_id=vulnerability_id,
                    source_record_id=selected.source_record_id,
                    source_record_revision_id=selected.source_record_revision_id,
                    extraction_id=selected.extraction_id,
                ),
                policy_version=PRODUCTION_POLICY_VERSION,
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
        ),
        policy_version=PRODUCTION_POLICY_VERSION,
        engine_version=__version__,
        evaluated_at=datetime.now(timezone.utc),
        supersedes_assessment_id=chain_head,
    )

    fingerprint, _ = AssessmentFingerprintService().compute_for_draft(
        connection, draft_result.draft, InputContentHasher()
    )
    if chain_head is not None:
        head_fingerprint = connection.execute(
            select(Assessment.input_fingerprint).where(Assessment.id == chain_head)
        ).scalar_one()
        if head_fingerprint == fingerprint:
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

    persisted = AssessmentNotificationIntegration().persist(
        connection,
        draft_result.draft,
        channel=_UBUNTU_ASSESSMENT_CHANNEL,
        cve_id=cve_id,
        source=UBUNTU_OVAL_SOURCE_CODE,
        inventory_snapshot_at=sealed_at,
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
        if result.extractor_code == UBUNTU_OVAL_EXTRACTOR_CODE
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


def _resolve_assessment_chain_head(
    connection, *, vulnerability_id: int, inventory_snapshot_id: int
) -> int | None:
    rows = connection.execute(
        select(Assessment.id, Assessment.supersedes_assessment_id).where(
            Assessment.vulnerability_id == vulnerability_id,
            Assessment.inventory_snapshot_id == inventory_snapshot_id,
        )
    ).all()
    if not rows:
        return None
    predecessors = {row.id: row.supersedes_assessment_id for row in rows}
    roots = [row.id for row in rows if row.supersedes_assessment_id is None]
    if len(roots) != 1:
        raise UbuntuAssessmentError(
            "Assessment chain root is missing or ambiguous for vulnerability {} "
            "and snapshot {}.".format(vulnerability_id, inventory_snapshot_id)
        )
    head = roots[0]
    seen = {head}
    while True:
        successors = [
            candidate
            for candidate, predecessor in predecessors.items()
            if predecessor == head and candidate not in seen
        ]
        if not successors:
            return head
        if len(successors) > 1:
            raise UbuntuAssessmentError(
                "Assessment chain branches at assessment {}.".format(head)
            )
        head = successors[0]
        seen.add(head)


__all__ = [
    "NvdSourceNotRegisteredError",
    "NvdSyncResult",
    "CisaKevSourceNotRegisteredError",
    "CisaKevSyncResult",
    "NginxSecuritySourceNotRegisteredError",
    "NginxSecuritySyncResult",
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
