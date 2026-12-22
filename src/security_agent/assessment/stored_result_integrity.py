"""Shared read-only integrity validation for stored Assessment results.

One validator serves both the conservative prefilter and the full-runner reuse
gate; integrity rules are never duplicated. It classifies every outcome into
exactly one of two disjoint classes:

* a **verdict** — the validation completed and the persisted content is
  valid or invalid for closed reason codes. Missing, malformed or
  inconsistent stored results are verdict-invalid; consumers (prefilter:
  ineligible, reuse gate: persist a successor) act on the verdict alone.
* an **operational failure** — database read errors, an inactive or corrupt
  transaction, or a state that prevents establishing the scope at all
  (missing owner version rows, unreadable snapshot). The validator raises
  :class:`StoredResultIntegrityError`; consumers must never convert this into
  a successor, because that would mask an underlying infrastructure problem.

The validator reads through the caller-provided connection inside the
caller-owned transaction and never writes.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.engine import Connection
from sqlalchemy.exc import SQLAlchemyError

from security_agent import __version__
from security_agent.assessment.assessment_draft_builder import (
    PRODUCT_SCOPE_NEGATIVE_REASON_CODE,
)
from security_agent.assessment.exceptions import AssessmentIntegrityError
from security_agent.assessment.hashing import ASSESSMENT_HASH_SCHEME
from security_agent.assessment.production_policy import (
    EXPECTED_OS_DISTRIBUTION_NAME,
    EXPECTED_OS_DISTRIBUTION_VERSION,
    PRODUCTION_POLICY_VERSION,
)
from security_agent.assessment.state_receipts import (
    ASSESSMENT_STATE_MANIFEST_SCHEME,
    REASON_MANIFEST_DIGEST_MISMATCH,
    REASON_SCOPE_UNAVAILABLE,
    REASON_SEMANTICS_IDENTITY_CHANGED,
    REASON_STATE_MANIFEST_CHANGED,
    AssessmentStateReceiptService,
    ReceiptStateCache,
    parse_receipt_manifest,
    validate_receipt_with_state,
)
from security_agent.inventory.models import (
    InventoryComponent,
    InventorySnapshot,
    InventorySnapshotSeal,
)
from security_agent.vulnerability.models import (
    ASSESSMENT_STATE_SCHEMA_VERSION,
    AffectedProductClaim,
    AffectedProductExtraction,
    AssessmentEvidence,
    AssessmentInput,
    AssessmentStateReceipt,
    SourceRecordRevision,
    VulnerabilitySourceRecord,
)


# Verdict reason codes (closed set).
REASON_STATUS_REASON_INVALID = "status_reason_invalid"
REASON_GUARD_TRACE_INCONSISTENT = "guard_trace_inconsistent"
REASON_POLICY_VERSION_INCOMPATIBLE = "policy_version_incompatible"
REASON_ENGINE_VERSION_INCOMPATIBLE = "engine_version_incompatible"
REASON_FINGERPRINT_SCHEME_INVALID = "fingerprint_scheme_invalid"
REASON_FINGERPRINT_FORMAT_INVALID = "fingerprint_format_invalid"
REASON_ASSESSMENT_SCOPE_MISMATCH = "assessment_scope_mismatch"
REASON_INPUT_PROVENANCE_INVALID = "input_provenance_invalid"
REASON_SNAPSHOT_NOT_SEALED = "snapshot_not_sealed"
REASON_SNAPSHOT_NOT_CURRENT = "snapshot_not_current"
REASON_DISTRIBUTION_GUARD_REJECTED = "distribution_guard_rejected"
REASON_RECEIPT_MISSING = "receipt_missing"
REASON_RECEIPT_DUPLICATE = "receipt_duplicate"
REASON_RECEIPT_SCHEMA_UNSUPPORTED = "receipt_schema_unsupported"
REASON_RECEIPT_SCOPE_MISMATCH = "receipt_scope_mismatch"
REASON_RECEIPT_MANIFEST_INVALID = "receipt_manifest_invalid"
REASON_RECEIPT_OWNER_VERSIONS_INVALID = "receipt_owner_versions_invalid"
REASON_RECEIPT_SEMANTICS_DIGEST_INVALID = "receipt_semantics_digest_invalid"
REASON_RECEIPT_MANIFEST_DIGEST_MISMATCH = "receipt_manifest_digest_mismatch"
REASON_RECEIPT_STATE_CHANGED = "receipt_state_changed"
REASON_RECEIPT_SEMANTICS_STALE = "receipt_semantics_stale"

# The closed set of legal (status, reason_code) pairs the production
# aggregator and negative-verdict guard can persist. Derived from
# AssessmentAggregator.aggregate and build_ubuntu_assessment_draft; pinned by
# tests so the vocabulary cannot drift silently.
LEGAL_STATUS_REASONS: Mapping[str, frozenset] = {
    "affected": frozenset({"component_affected"}),
    "needs_review": frozenset({"component_needs_review"}),
    "not_affected": frozenset({"all_components_not_affected"}),
    "unknown": frozenset(
        {
            "no_current_claims",
            "no_product_results",
            "selection_coverage_incomplete",
            "component_unknown",
            "insufficient_aggregation_evidence",
            PRODUCT_SCOPE_NEGATIVE_REASON_CODE,
        }
    ),
}

_SHA256_HEX_CHARACTERS = frozenset("0123456789abcdef")


class StoredResultIntegrityError(RuntimeError):
    """Operational failure: the validation could not be completed.

    Raised for database read errors, inactive transactions and states that
    prevent establishing the scope. Consumers must fail closed (ineligible /
    failed candidate), never persist a successor on this basis.
    """


@dataclass(frozen=True)
class StoredResultIntegrityResult:
    """Verdict of one stored-result validation (never an operational state)."""

    valid: bool
    reasons: tuple[str, ...]
    receipt_id: int | None = None
    receipt_manifest_digest: str | None = None


def _is_sha256_hex(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in _SHA256_HEX_CHARACTERS for character in value)
    )


def _is_caller_transaction(connection: Connection) -> bool:
    """True only for a caller-owned physical SQLite transaction.

    Mirrors the persistence and Outbox contract: a lazy read-only autobegin
    transaction is not a caller-owned transaction, because the validator's
    fail-closed semantics require the caller to own the transaction boundary.
    """
    if connection.dialect.name != "sqlite" or not connection.in_transaction():
        return False
    try:
        dbapi_connection = connection.connection.driver_connection
        return bool(dbapi_connection.in_transaction)
    except (AttributeError, SQLAlchemyError):
        return False


class StoredResultIntegrityValidator:
    """Validate one stored Assessment result and its receipt, fail-closed.

    Every method reads through the caller-provided connection and never opens
    or commits a transaction.
    """

    def __init__(
        self, *, receipt_service: AssessmentStateReceiptService | None = None
    ) -> None:
        self._receipt_service = receipt_service or AssessmentStateReceiptService()

    def validate(
        self,
        connection: Connection,
        *,
        assessment: Mapping,
        vulnerability_id: int,
        inventory_snapshot_id: int,
        check_snapshot_currency: bool = False,
    ) -> StoredResultIntegrityResult:
        """Validate one chain-head Assessment row and its receipt.

        ``assessment`` is the persisted row as a mapping. The receipt is
        loaded by assessment ID; missing or duplicate receipts are
        verdict-invalid. Operational faults raise
        :class:`StoredResultIntegrityError`.
        """
        try:
            return self._validate(
                connection,
                assessment=assessment,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=inventory_snapshot_id,
                check_snapshot_currency=check_snapshot_currency,
            )
        except StoredResultIntegrityError:
            raise
        except AssessmentIntegrityError as error:
            raise StoredResultIntegrityError(
                "Stored-result validation cannot establish the state scope: {}".format(
                    error
                )
            ) from error
        except SQLAlchemyError as error:
            raise StoredResultIntegrityError(
                "Stored-result validation hit a database error."
            ) from error
        except Exception as error:  # internal invariant: fail closed upward
            raise StoredResultIntegrityError(
                "Stored-result validation could not complete."
            ) from error

    def _validate(
        self,
        connection: Connection,
        *,
        assessment: Mapping,
        vulnerability_id: int,
        inventory_snapshot_id: int,
        check_snapshot_currency: bool,
    ) -> StoredResultIntegrityResult:
        if not _is_caller_transaction(connection):
            raise StoredResultIntegrityError(
                "Stored-result validation requires the caller-owned transaction."
            )

        assessment_id = int(assessment["id"])
        state = ReceiptStateCache(connection)
        reasons: list[str] = []
        reasons.extend(
            self._check_assessment_row(
                connection,
                assessment,
                assessment_id=assessment_id,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=inventory_snapshot_id,
            )
        )
        reasons.extend(
            self._check_snapshot(
                connection, inventory_snapshot_id, state=state
            )
        )
        if check_snapshot_currency:
            reasons.extend(
                self._check_snapshot_currency(
                    connection, inventory_snapshot_id, state=state
                )
            )
        reasons.extend(self._check_distribution_guard(connection, inventory_snapshot_id))

        receipt, receipt_problem = self._load_receipt(connection, assessment_id)
        if receipt_problem is not None:
            reasons.append(receipt_problem)
            receipt_id = None
            receipt_digest = None
        else:
            reasons.extend(
                self._check_receipt(
                    connection,
                    receipt,
                    assessment_id=assessment_id,
                    vulnerability_id=vulnerability_id,
                    inventory_snapshot_id=inventory_snapshot_id,
                    state=state,
                )
            )
            receipt_id = int(receipt["id"])
            receipt_digest = str(receipt["manifest_digest"])

        return StoredResultIntegrityResult(
            valid=not reasons,
            reasons=tuple(dict.fromkeys(reasons)),
            receipt_id=receipt_id,
            receipt_manifest_digest=receipt_digest,
        )

    # -- Assessment row ----------------------------------------------------

    def _check_assessment_row(
        self,
        connection: Connection,
        assessment: Mapping,
        *,
        assessment_id: int,
        vulnerability_id: int,
        inventory_snapshot_id: int,
    ) -> list[str]:
        reasons: list[str] = []
        if (
            int(assessment["vulnerability_id"]) != vulnerability_id
            or int(assessment["inventory_snapshot_id"]) != inventory_snapshot_id
        ):
            reasons.append(REASON_ASSESSMENT_SCOPE_MISMATCH)

        status = str(assessment["status"])
        reason_code = str(assessment["reason_code"])
        allowed = LEGAL_STATUS_REASONS.get(status)
        if allowed is None or reason_code not in allowed:
            reasons.append(REASON_STATUS_REASON_INVALID)

        if str(assessment["policy_version"]) != PRODUCTION_POLICY_VERSION:
            reasons.append(REASON_POLICY_VERSION_INCOMPATIBLE)
        if str(assessment["engine_version"]) != __version__:
            reasons.append(REASON_ENGINE_VERSION_INCOMPATIBLE)

        if str(assessment["fingerprint_scheme"]) != ASSESSMENT_HASH_SCHEME:
            reasons.append(REASON_FINGERPRINT_SCHEME_INVALID)
        if not _is_sha256_hex(assessment["input_fingerprint"]):
            reasons.append(REASON_FINGERPRINT_FORMAT_INVALID)

        if not self._guard_trace_consistent(assessment):
            reasons.append(REASON_GUARD_TRACE_INCONSISTENT)

        if not self._check_input_provenance(
            connection,
            assessment_id=assessment_id,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
        ):
            reasons.append(REASON_INPUT_PROVENANCE_INVALID)
        return reasons

    @staticmethod
    def _guard_trace_consistent(assessment: Mapping) -> bool:
        """The persisted guard section must agree with the persisted verdict.

        The negative-verdict guard is applied exactly when the persisted
        status is ``unknown`` with reason ``product_scope_excluded_claims``;
        it downgrades ``not_affected`` to ``unknown`` and is never applied to
        ``affected`` or ``needs_review``.
        """
        trace = assessment["decision_trace"]
        if not isinstance(trace, dict):
            return False
        guard = trace.get("guard")
        if not isinstance(guard, dict):
            return False
        applied = guard.get("applied")
        if type(applied) is not bool:
            return False

        status = str(assessment["status"])
        reason_code = str(assessment["reason_code"])
        expected_applied = (
            status == "unknown"
            and reason_code == PRODUCT_SCOPE_NEGATIVE_REASON_CODE
        )
        if applied != expected_applied:
            return False

        excluded = guard.get("excluded_claims")
        if type(excluded) is not int or excluded < 0:
            return False
        if applied:
            return (
                guard.get("original_status") == "not_affected"
                and guard.get("final_status") == "unknown"
                and guard.get("reason_code") == PRODUCT_SCOPE_NEGATIVE_REASON_CODE
                and excluded > 0
            )
        return guard.get("reason_code") is None and guard.get("final_status") == status

    def _check_input_provenance(
        self,
        connection: Connection,
        *,
        assessment_id: int,
        vulnerability_id: int,
        inventory_snapshot_id: int,
    ) -> bool:
        """Every persisted input and evidence row must resolve inside scope.

        Content equality is the reuse gate's fingerprint comparison; this
        check establishes that the provenance references exist and belong to
        this Assessment's scope. Dangling references are verdict-invalid.
        """
        input_table = AssessmentInput.__table__
        rows = connection.execute(
            select(input_table).where(input_table.c.assessment_id == assessment_id)
        ).mappings().all()
        if not rows:
            return False

        for row in rows:
            if (
                int(row["vulnerability_id"]) != vulnerability_id
                or int(row["inventory_snapshot_id"]) != inventory_snapshot_id
            ):
                return False

        component_ids = sorted(
            {int(row["inventory_component_id"]) for row in rows if row["inventory_component_id"] is not None}
        )
        revision_ids = sorted(
            {int(row["source_record_revision_id"]) for row in rows if row["source_record_revision_id"] is not None}
        )
        correlation_ids = sorted(
            {int(row["vulnerability_source_record_id"]) for row in rows if row["vulnerability_source_record_id"] is not None}
        )
        extraction_ids = sorted(
            {int(row["affected_product_extraction_id"]) for row in rows if row["affected_product_extraction_id"] is not None}
        )
        claim_ids = sorted(
            {int(row["affected_product_claim_id"]) for row in rows if row["affected_product_claim_id"] is not None}
        )

        component_snapshots: dict[int, int] = {}
        if component_ids:
            table = InventoryComponent.__table__
            component_snapshots = {
                int(item[0]): int(item[1])
                for item in connection.execute(
                    select(table.c.id, table.c.snapshot_id).where(
                        table.c.id.in_(component_ids)
                    )
                ).all()
            }

        revisions: set[int] = set()
        if revision_ids:
            table = SourceRecordRevision.__table__
            revisions = {
                int(item[0])
                for item in connection.execute(
                    select(table.c.id).where(table.c.id.in_(revision_ids))
                ).all()
            }

        correlation_scopes: dict[int, int] = {}
        if correlation_ids:
            table = VulnerabilitySourceRecord.__table__
            correlation_scopes = {
                int(item[0]): int(item[1])
                for item in connection.execute(
                    select(table.c.id, table.c.vulnerability_id).where(
                        table.c.id.in_(correlation_ids)
                    )
                ).all()
            }

        extraction_revisions: dict[int, int] = {}
        if extraction_ids:
            table = AffectedProductExtraction.__table__
            extraction_revisions = {
                int(item[0]): int(item[1])
                for item in connection.execute(
                    select(table.c.id, table.c.source_record_revision_id).where(
                        table.c.id.in_(extraction_ids)
                    )
                ).all()
            }

        claim_references: dict[int, tuple[int, int, int]] = {}
        if claim_ids:
            table = AffectedProductClaim.__table__
            claim_references = {
                int(item[0]): (int(item[1]), int(item[2]), int(item[3]))
                for item in connection.execute(
                    select(
                        table.c.id,
                        table.c.vulnerability_id,
                        table.c.source_record_revision_id,
                        table.c.extraction_id,
                    ).where(table.c.id.in_(claim_ids))
                ).all()
            }

        for row in rows:
            input_type = str(row["input_type"])
            if input_type == "inventory_component":
                if (
                    component_snapshots.get(int(row["inventory_component_id"]))
                    != inventory_snapshot_id
                ):
                    return False
            elif input_type == "inventory_component_slot":
                if row["component_type"] not in ("operating_system", "nginx"):
                    return False
                if row["descriptor_json"] is None:
                    return False
            elif input_type == "source_record_revision":
                if int(row["source_record_revision_id"]) not in revisions:
                    return False
            elif input_type == "vulnerability_source_record":
                if (
                    correlation_scopes.get(int(row["vulnerability_source_record_id"]))
                    != vulnerability_id
                ):
                    return False
            elif input_type == "affected_product_extraction":
                if (
                    extraction_revisions.get(int(row["affected_product_extraction_id"]))
                    != int(row["source_record_revision_id"])
                ):
                    return False
            elif input_type == "affected_product_claim":
                reference = claim_references.get(int(row["affected_product_claim_id"]))
                if reference is None:
                    return False
                claim_vulnerability, claim_revision, claim_extraction = reference
                if claim_vulnerability != vulnerability_id:
                    return False
                if claim_revision != int(row["source_record_revision_id"]) or (
                    claim_extraction != int(row["affected_product_extraction_id"])
                ):
                    return False
            else:
                # Constraint-guarded; an unknown type can never be valid.
                return False

        evidence_table = AssessmentEvidence.__table__
        evidence_rows = connection.execute(
            select(evidence_table.c.assessment_input_id).where(
                evidence_table.c.assessment_id == assessment_id
            )
        ).all()
        if not evidence_rows:
            return False
        input_ids = {int(row["id"]) for row in rows}
        return all(int(item[0]) in input_ids for item in evidence_rows)

    # -- Snapshot, currency and distribution guard --------------------------

    def _check_snapshot(
        self,
        connection: Connection,
        inventory_snapshot_id: int,
        *,
        state: ReceiptStateCache,
    ) -> list[str]:
        seal_table = InventorySnapshotSeal.__table__
        sealed_at = connection.execute(
            select(seal_table.c.sealed_at).where(
                seal_table.c.snapshot_id == inventory_snapshot_id
            )
        ).scalar_one_or_none()
        if sealed_at is None:
            return [REASON_SNAPSHOT_NOT_SEALED]
        asset_id = state.snapshot_asset_id(inventory_snapshot_id)
        if asset_id is None:
            raise StoredResultIntegrityError(
                "InventorySnapshot {} does not exist; the scope cannot be "
                "established.".format(inventory_snapshot_id)
            )
        return []

    def _check_snapshot_currency(
        self,
        connection: Connection,
        inventory_snapshot_id: int,
        *,
        state: ReceiptStateCache,
    ) -> list[str]:
        """The receipt's snapshot must be the latest sealed one for its asset.

        Currency is resolved inside the caller's transaction, so a snapshot
        sealed after the receipt was written makes it ineligible even if the
        receipt otherwise matches.
        """
        snapshot_table = InventorySnapshot.__table__
        asset_id = state.snapshot_asset_id(inventory_snapshot_id)
        if asset_id is None:
            raise StoredResultIntegrityError(
                "InventorySnapshot {} does not exist; currency cannot be "
                "established.".format(inventory_snapshot_id)
            )
        seal_table = InventorySnapshotSeal.__table__
        latest = connection.execute(
            select(snapshot_table.c.id)
            .join(seal_table, seal_table.c.snapshot_id == snapshot_table.c.id)
            .where(snapshot_table.c.asset_id == asset_id)
            .order_by(snapshot_table.c.id.desc())
            .limit(1)
        ).scalar_one_or_none()
        if latest != inventory_snapshot_id:
            return [REASON_SNAPSHOT_NOT_CURRENT]
        return []

    def _check_distribution_guard(
        self, connection: Connection, inventory_snapshot_id: int
    ) -> list[str]:
        table = InventoryComponent.__table__
        row = connection.execute(
            select(table.c.distribution_name, table.c.distribution_version).where(
                table.c.snapshot_id == inventory_snapshot_id,
                table.c.component_type == "operating_system",
            )
        ).one_or_none()
        if row is None:
            raise StoredResultIntegrityError(
                "Inventory snapshot {} has no operating-system component; the "
                "distribution guard cannot be evaluated.".format(inventory_snapshot_id)
            )
        name = (row[0] or "").strip().casefold()
        version = row[1].strip() if row[1] is not None else ""
        if (
            name != EXPECTED_OS_DISTRIBUTION_NAME.strip().casefold()
            or version != EXPECTED_OS_DISTRIBUTION_VERSION
        ):
            return [REASON_DISTRIBUTION_GUARD_REJECTED]
        return []

    # -- Receipt ------------------------------------------------------------

    def _load_receipt(self, connection: Connection, assessment_id: int):
        table = AssessmentStateReceipt.__table__
        rows = connection.execute(
            select(table).where(table.c.assessment_id == assessment_id)
        ).mappings().all()
        if not rows:
            return None, REASON_RECEIPT_MISSING
        if len(rows) > 1:
            # Defensive: the unique assessment_id constraint makes this
            # unreachable; inconsistent lookups are verdict-invalid.
            return None, REASON_RECEIPT_DUPLICATE
        return rows[0], None

    def _check_receipt(
        self,
        connection: Connection,
        receipt: Mapping,
        *,
        assessment_id: int,
        vulnerability_id: int,
        inventory_snapshot_id: int,
        state: ReceiptStateCache,
    ) -> list[str]:
        reasons: list[str] = []
        if (
            int(receipt["assessment_id"]) != assessment_id
            or int(receipt["vulnerability_id"]) != vulnerability_id
            or int(receipt["inventory_snapshot_id"]) != inventory_snapshot_id
        ):
            reasons.append(REASON_RECEIPT_SCOPE_MISMATCH)
        if str(receipt["schema_version"]) != ASSESSMENT_STATE_SCHEMA_VERSION:
            reasons.append(REASON_RECEIPT_SCHEMA_UNSUPPORTED)
        if not _is_sha256_hex(receipt["semantics_digest"]):
            reasons.append(REASON_RECEIPT_SEMANTICS_DIGEST_INVALID)

        parsed = parse_receipt_manifest(receipt)
        recorded_digest = parsed.manifest_digest
        digest_wellformed = _is_sha256_hex(recorded_digest)
        if not digest_wellformed:
            reasons.append(REASON_RECEIPT_MANIFEST_INVALID)

        recorded_payload = parsed.payload
        if recorded_payload is None:
            reasons.append(REASON_RECEIPT_MANIFEST_INVALID)
        else:
            if recorded_payload.get("scheme") != ASSESSMENT_STATE_MANIFEST_SCHEME:
                reasons.append(REASON_RECEIPT_MANIFEST_INVALID)
            if recorded_payload.get("vulnerability_id") != vulnerability_id or (
                recorded_payload.get("inventory_snapshot_id")
                != inventory_snapshot_id
            ):
                reasons.append(REASON_RECEIPT_SCOPE_MISMATCH)
            owners = recorded_payload.get("owners")
            if not isinstance(owners, list):
                reasons.append(REASON_RECEIPT_OWNER_VERSIONS_INVALID)
            else:
                for item in owners:
                    if not isinstance(item, dict):
                        reasons.append(REASON_RECEIPT_OWNER_VERSIONS_INVALID)
                        break
                    owner_type = item.get("owner_type")
                    owner_id = item.get("owner_id")
                    version = item.get("version")
                    if (
                        not isinstance(owner_type, str)
                        or type(owner_id) is not int
                        or owner_id <= 0
                        or type(version) is not int
                        or version <= 0
                    ):
                        reasons.append(REASON_RECEIPT_OWNER_VERSIONS_INVALID)
                        break
            if digest_wellformed and not parsed.digest_matches():
                reasons.append(REASON_RECEIPT_MANIFEST_DIGEST_MISMATCH)

        # The state comparison (rebuilt manifest, owner versions, semantics)
        # is delegated to the receipt service so the rules live in one place.
        validation = validate_receipt_with_state(
            self._receipt_service,
            connection,
            receipt,
            parsed_manifest=parsed,
            state=state,
        )
        for reason in validation.reasons:
            if reason == REASON_MANIFEST_DIGEST_MISMATCH:
                if REASON_RECEIPT_MANIFEST_DIGEST_MISMATCH not in reasons:
                    reasons.append(REASON_RECEIPT_MANIFEST_DIGEST_MISMATCH)
            elif reason == REASON_STATE_MANIFEST_CHANGED:
                reasons.append(REASON_RECEIPT_STATE_CHANGED)
            elif reason == REASON_SEMANTICS_IDENTITY_CHANGED:
                reasons.append(REASON_RECEIPT_SEMANTICS_STALE)
            elif reason == REASON_SCOPE_UNAVAILABLE:
                # Missing owner version rows: the scope cannot be established.
                raise StoredResultIntegrityError(
                    "Receipt scope is unavailable; owner version rows are "
                    "missing."
                )
            else:
                raise StoredResultIntegrityError(
                    "Unrecognised receipt validation reason: {!r}.".format(reason)
                )
        return reasons


__all__ = [
    "LEGAL_STATUS_REASONS",
    "REASON_ASSESSMENT_SCOPE_MISMATCH",
    "REASON_DISTRIBUTION_GUARD_REJECTED",
    "REASON_ENGINE_VERSION_INCOMPATIBLE",
    "REASON_FINGERPRINT_FORMAT_INVALID",
    "REASON_FINGERPRINT_SCHEME_INVALID",
    "REASON_GUARD_TRACE_INCONSISTENT",
    "REASON_INPUT_PROVENANCE_INVALID",
    "REASON_POLICY_VERSION_INCOMPATIBLE",
    "REASON_RECEIPT_DUPLICATE",
    "REASON_RECEIPT_MANIFEST_DIGEST_MISMATCH",
    "REASON_RECEIPT_MANIFEST_INVALID",
    "REASON_RECEIPT_MISSING",
    "REASON_RECEIPT_OWNER_VERSIONS_INVALID",
    "REASON_RECEIPT_SCHEMA_UNSUPPORTED",
    "REASON_RECEIPT_SCOPE_MISMATCH",
    "REASON_RECEIPT_SEMANTICS_DIGEST_INVALID",
    "REASON_RECEIPT_SEMANTICS_STALE",
    "REASON_RECEIPT_STATE_CHANGED",
    "REASON_SNAPSHOT_NOT_CURRENT",
    "REASON_SNAPSHOT_NOT_SEALED",
    "REASON_STATUS_REASON_INVALID",
    "StoredResultIntegrityError",
    "StoredResultIntegrityResult",
    "StoredResultIntegrityValidator",
]