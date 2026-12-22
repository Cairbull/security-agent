"""Atomic persistence for prepared vulnerability assessments."""

from dataclasses import dataclass
from datetime import timezone

from sqlalchemy import exists, insert, null, select
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError

from security_agent.assessment.dto import AssessmentDraft, thaw_json
from security_agent.assessment.exceptions import (
    AssessmentHashError,
    AssessmentInputValidationError,
    AssessmentIntegrityError,
    AssessmentPersistenceError,
    AssessmentTransactionError,
)
from security_agent.assessment.fingerprint import (
    AssessmentFingerprintService,
    PreparedInputFingerprint,
)
from security_agent.assessment.hashing import (
    ASSESSMENT_HASH_SCHEME,
    CanonicalJSON,
    InputContentHasher,
)
from security_agent.assessment.semantics_identity import get_semantics_identity
from security_agent.assessment.state_receipts import AssessmentStateReceiptService
from security_agent.inventory.models import InventorySnapshotSeal, utc_timestamp
from security_agent.vulnerability.models import (
    Assessment,
    AssessmentEvidence,
    AssessmentInput,
    Vulnerability,
)


@dataclass(frozen=True)
class PersistedAssessment:
    assessment_id: int
    input_count: int
    evidence_count: int
    input_fingerprint: str
    fingerprint_scheme: str
    state_receipt_id: int


class AssessmentPersistenceService:
    """Save a prepared Assessment without taking ownership of its transaction."""

    def __init__(
        self,
        *,
        content_hasher: InputContentHasher | None = None,
        fingerprint_service: AssessmentFingerprintService | None = None,
        state_receipt_service: AssessmentStateReceiptService | None = None,
    ) -> None:
        self._content_hasher = content_hasher or InputContentHasher()
        self._fingerprint_service = fingerprint_service or AssessmentFingerprintService()
        self._state_receipt_service = (
            state_receipt_service or AssessmentStateReceiptService()
        )

    def persist(
        self,
        connection: Connection,
        draft: AssessmentDraft,
        *,
        prepared_fingerprint: PreparedInputFingerprint | None = None,
    ) -> PersistedAssessment:
        if not isinstance(draft, AssessmentDraft):
            raise AssessmentInputValidationError("draft must be an AssessmentDraft.")
        _require_sqlite_transaction(connection)
        if prepared_fingerprint is not None:
            fingerprint, hashed_inputs = self._fingerprint_service.validate_prepared(
                connection, draft, prepared_fingerprint
            )
        else:
            fingerprint, hashed_inputs = None, None

        try:
            with connection.begin_nested():
                self._validate_assessment_scope(connection, draft)
                if prepared_fingerprint is None:
                    fingerprint, hashed_inputs = (
                        self._fingerprint_service.compute_for_draft(
                            connection, draft, self._content_hasher
                        )
                    )
                assessment_id = self._insert_assessment(connection, draft, fingerprint)
                input_ids = self._insert_inputs(
                    connection, assessment_id, draft, hashed_inputs
                )
                evidence_count = self._insert_evidence(
                    connection, assessment_id, draft, input_ids
                )
                if len(input_ids) != len(draft.inputs) or evidence_count != len(draft.evidence):
                    raise AssessmentPersistenceError(
                        "Persisted row counts did not match the validated draft."
                    )
                state_receipt_id = self._state_receipt_service.insert_receipt(
                    connection,
                    assessment_id=assessment_id,
                    vulnerability_id=draft.assessment.vulnerability_id,
                    inventory_snapshot_id=draft.assessment.inventory_snapshot_id,
                    semantics_digest=get_semantics_identity(),
                )
            return PersistedAssessment(
                assessment_id=assessment_id,
                input_count=len(input_ids),
                evidence_count=evidence_count,
                input_fingerprint=fingerprint,
                fingerprint_scheme=ASSESSMENT_HASH_SCHEME,
                state_receipt_id=state_receipt_id,
            )
        except AssessmentPersistenceError:
            raise
        except IntegrityError as error:
            raise AssessmentIntegrityError(
                "Assessment persistence violated a database constraint."
            ) from error
        except OperationalError as error:
            raise AssessmentPersistenceError(
                "SQLite failed while persisting the Assessment."
            ) from error
        except SQLAlchemyError as error:
            raise AssessmentPersistenceError(
                "Database operation failed while persisting the Assessment."
            ) from error

    @staticmethod
    def _validate_assessment_scope(connection: Connection, draft: AssessmentDraft) -> None:
        data = draft.assessment
        vulnerability = Vulnerability.__table__
        if connection.execute(
            select(exists().where(vulnerability.c.id == data.vulnerability_id))
        ).scalar_one() is False:
            raise AssessmentIntegrityError("Assessment Vulnerability does not exist.")

        seal = InventorySnapshotSeal.__table__
        if connection.execute(
            select(exists().where(seal.c.snapshot_id == data.inventory_snapshot_id))
        ).scalar_one() is False:
            raise AssessmentIntegrityError("Assessment InventorySnapshot is not sealed.")

        assessment = Assessment.__table__
        if data.supersedes_assessment_id is None:
            root_exists = connection.execute(
                select(
                    exists().where(
                        assessment.c.vulnerability_id == data.vulnerability_id,
                        assessment.c.inventory_snapshot_id == data.inventory_snapshot_id,
                        assessment.c.supersedes_assessment_id.is_(None),
                    )
                )
            ).scalar_one()
            if root_exists:
                raise AssessmentIntegrityError(
                    "An Assessment root already exists for this Vulnerability and Snapshot."
                )
            return

        predecessor = connection.execute(
            select(
                assessment.c.vulnerability_id,
                assessment.c.inventory_snapshot_id,
                assessment.c.evaluated_at,
            ).where(assessment.c.id == data.supersedes_assessment_id)
        ).mappings().one_or_none()
        if predecessor is None:
            raise AssessmentIntegrityError("Assessment predecessor does not exist.")
        if (
            predecessor["vulnerability_id"] != data.vulnerability_id
            or predecessor["inventory_snapshot_id"] != data.inventory_snapshot_id
        ):
            raise AssessmentIntegrityError("Assessment predecessor belongs to another scope.")
        evaluated_at = _format_utc(data.evaluated_at)
        if predecessor["evaluated_at"] > evaluated_at:
            raise AssessmentIntegrityError("Assessment time precedes its predecessor.")
        successor_exists = connection.execute(
            select(exists().where(assessment.c.supersedes_assessment_id == data.supersedes_assessment_id))
        ).scalar_one()
        if successor_exists:
            raise AssessmentIntegrityError("Assessment predecessor already has a successor.")

    @staticmethod
    def _insert_assessment(
        connection: Connection, draft: AssessmentDraft, fingerprint: str
    ) -> int:
        data = draft.assessment
        table = Assessment.__table__
        return connection.execute(
            insert(table)
            .values(
                vulnerability_id=data.vulnerability_id,
                inventory_snapshot_id=data.inventory_snapshot_id,
                status=data.status,
                policy_version=data.policy_version,
                engine_version=data.engine_version,
                engine_build_ref=data.engine_build_ref,
                input_fingerprint=fingerprint,
                fingerprint_scheme=ASSESSMENT_HASH_SCHEME,
                decision_trace=_json_value(data.decision_trace),
                reason_code=data.reason_code,
                summary=data.summary,
                supersedes_assessment_id=data.supersedes_assessment_id,
                evaluated_at=_format_utc(data.evaluated_at),
            )
            .returning(table.c.id)
        ).scalar_one()

    @staticmethod
    def _insert_inputs(connection, assessment_id, draft, hashed_inputs):
        table = AssessmentInput.__table__
        input_ids: dict[str, int] = {}
        for hashed in hashed_inputs:
            item = hashed.draft
            values = {
                "assessment_id": assessment_id,
                "vulnerability_id": draft.assessment.vulnerability_id,
                "inventory_snapshot_id": draft.assessment.inventory_snapshot_id,
                "input_type": item.input_type,
                **item.references(),
                "component_type": getattr(item, "component_type", None),
                "descriptor_json": (
                    _json_value(item.descriptor_json)
                    if getattr(item, "input_type") == "inventory_component_slot"
                    else null()
                ),
                "content_hash": hashed.content_hash,
                "hash_scheme": ASSESSMENT_HASH_SCHEME,
                "selection_reason": item.selection_reason,
                "created_at": utc_timestamp(),
            }
            input_id = connection.execute(
                insert(table).values(**values).returning(table.c.id)
            ).scalar_one()
            input_ids[item.input_key] = input_id
        return input_ids

    @staticmethod
    def _insert_evidence(connection, assessment_id, draft, input_ids):
        table = AssessmentEvidence.__table__
        count = 0
        for item in draft.evidence:
            connection.execute(
                insert(table).values(
                    assessment_id=assessment_id,
                    assessment_input_id=input_ids[item.input_key],
                    evidence_type=item.evidence_type,
                    polarity=item.polarity,
                    details_json=(
                        _json_value(item.details_json)
                        if item.details_json is not None
                        else null()
                    ),
                    explanation=item.explanation,
                    created_at=utc_timestamp(),
                )
            )
            count += 1
        return count


def _require_sqlite_transaction(connection: Connection) -> None:
    if connection.dialect.name != "sqlite" or not connection.in_transaction():
        raise AssessmentTransactionError(
            "AssessmentPersistenceService requires a caller-owned SQLite transaction."
        )
    try:
        dbapi_connection = connection.connection.driver_connection
        physically_active = dbapi_connection.in_transaction
    except (AttributeError, SQLAlchemyError) as error:
        raise AssessmentTransactionError(
            "Could not verify the physical SQLite transaction state."
        ) from error
    if not physically_active:
        raise AssessmentTransactionError(
            "A physical SQLite transaction is required; issue BEGIN IMMEDIATE before persist()."
        )


def _format_utc(value) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise AssessmentInputValidationError("evaluated_at must be timezone-aware.")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _json_value(value):
    return CanonicalJSON.normalize(thaw_json(value))
