"""Deterministic fingerprints for an Assessment's selected inputs."""

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from sqlalchemy.exc import SQLAlchemyError

from security_agent.assessment.dto import AssessmentData, AssessmentDraft, InputDraft
from security_agent.assessment.exceptions import (
    AssessmentHashError,
    AssessmentInputValidationError,
    AssessmentIntegrityError,
    AssessmentTransactionError,
)
from security_agent.assessment.hashing import (
    ASSESSMENT_HASH_SCHEME,
    CanonicalJSON,
    InputContentHasher,
)

if TYPE_CHECKING:
    from sqlalchemy.engine import Connection


@dataclass(frozen=True)
class HashedInput:
    draft: InputDraft
    content_hash: str


@dataclass(frozen=True)
class PreparedInputFingerprint:
    """An input fingerprint bound to one draft and one active transaction."""

    fingerprint: str
    hashed_inputs: tuple[HashedInput, ...]
    fingerprint_scheme: str
    vulnerability_id: int
    inventory_snapshot_id: int
    _connection: "Connection" = field(repr=False, compare=False)
    _transaction: object = field(repr=False, compare=False)
    _total_changes: int = field(repr=False, compare=False)


class AssessmentFingerprintService:
    """Build a stable input manifest without incorporating the assessment result."""

    def compute_for_draft(
        self,
        connection: "Connection",
        draft: AssessmentDraft,
        content_hasher: "InputContentHasher",
    ) -> tuple[str, tuple[HashedInput, ...]]:
        if type(content_hasher) is InputContentHasher:
            content_hashes = content_hasher.hash_inputs(
                connection, draft.inputs, draft.assessment
            )
        else:
            content_hashes = tuple(
                content_hasher.hash_input(connection, item, draft.assessment)
                for item in draft.inputs
            )
        hashed_inputs = tuple(
            HashedInput(item, content_hash)
            for item, content_hash in zip(draft.inputs, content_hashes, strict=True)
        )
        return self.compute(draft.assessment, hashed_inputs), hashed_inputs

    def prepare_for_draft(
        self,
        connection: "Connection",
        draft: AssessmentDraft,
        content_hasher: "InputContentHasher",
    ) -> PreparedInputFingerprint:
        if not isinstance(draft, AssessmentDraft):
            raise AssessmentInputValidationError("draft must be an AssessmentDraft.")
        transaction, total_changes = _require_transaction_snapshot(connection)
        fingerprint, hashed_inputs = self.compute_for_draft(
            connection, draft, content_hasher
        )
        _verify_transaction_snapshot(connection, transaction, total_changes)
        data = draft.assessment
        return PreparedInputFingerprint(
            fingerprint=fingerprint,
            hashed_inputs=hashed_inputs,
            fingerprint_scheme=ASSESSMENT_HASH_SCHEME,
            vulnerability_id=data.vulnerability_id,
            inventory_snapshot_id=data.inventory_snapshot_id,
            _connection=connection,
            _transaction=transaction,
            _total_changes=total_changes,
        )

    def validate_prepared(
        self,
        connection: "Connection",
        draft: AssessmentDraft,
        prepared: PreparedInputFingerprint,
    ) -> tuple[str, tuple[HashedInput, ...]]:
        """Verify a prepared fingerprint without querying the database."""
        if type(prepared) is not PreparedInputFingerprint:
            raise AssessmentInputValidationError(
                "prepared_fingerprint must be a PreparedInputFingerprint."
            )
        if prepared.fingerprint_scheme != ASSESSMENT_HASH_SCHEME:
            raise AssessmentIntegrityError(
                "prepared_fingerprint scheme does not match the Assessment scheme."
            )
        data = draft.assessment
        if (
            prepared.vulnerability_id != data.vulnerability_id
            or prepared.inventory_snapshot_id != data.inventory_snapshot_id
        ):
            raise AssessmentIntegrityError(
                "prepared_fingerprint belongs to another Assessment scope."
            )
        hashed_inputs = prepared.hashed_inputs
        if not isinstance(hashed_inputs, tuple) or len(hashed_inputs) != len(
            draft.inputs
        ):
            raise AssessmentIntegrityError(
                "prepared_fingerprint does not match the draft inputs."
            )
        for hashed, item in zip(hashed_inputs, draft.inputs, strict=True):
            if not isinstance(hashed, HashedInput) or hashed.draft != item:
                raise AssessmentIntegrityError(
                    "prepared_fingerprint does not match the draft inputs."
                )
        try:
            expected = self.compute(data, hashed_inputs)
        except AssessmentHashError as error:
            raise AssessmentIntegrityError(
                "prepared_fingerprint contains invalid hashed inputs."
            ) from error
        if prepared.fingerprint != expected:
            raise AssessmentIntegrityError(
                "prepared_fingerprint does not match the draft inputs."
            )
        if prepared._connection is not connection:
            raise AssessmentIntegrityError(
                "prepared_fingerprint belongs to another connection."
            )
        _verify_transaction_snapshot(
            connection, prepared._transaction, prepared._total_changes
        )
        return expected, hashed_inputs

    def compute(
        self,
        assessment: AssessmentData,
        inputs: Sequence[HashedInput],
    ) -> str:
        manifest_inputs = []
        for hashed in inputs:
            if len(hashed.content_hash) != 64 or any(
                char not in "0123456789abcdef" for char in hashed.content_hash
            ):
                raise AssessmentHashError("Input content_hash is not lowercase SHA-256 hex.")
            draft = hashed.draft
            manifest_inputs.append(
                {
                    "input_type": draft.input_type,
                    "references": draft.references(),
                    "content_hash": hashed.content_hash,
                    "hash_scheme": ASSESSMENT_HASH_SCHEME,
                    "selection_reason": draft.selection_reason,
                    "descriptor_json": draft.descriptor(),
                }
            )

        # Sort by the full canonical representation; repeated entries are retained.
        manifest_inputs.sort(key=CanonicalJSON.dumps)
        manifest = {
            "fingerprint_scheme": ASSESSMENT_HASH_SCHEME,
            "vulnerability_id": assessment.vulnerability_id,
            "inventory_snapshot_id": assessment.inventory_snapshot_id,
            # policy_version covers the complete Assessment Policy, including
            # source-to-extractor expectations and semantic roles.
            "assessment_policy_version": assessment.policy_version,
            "inputs": manifest_inputs,
        }
        return CanonicalJSON.digest(manifest)


def _require_transaction_snapshot(connection: "Connection") -> tuple[object, int]:
    if connection.dialect.name != "sqlite" or not connection.in_transaction():
        raise AssessmentTransactionError(
            "AssessmentFingerprintService requires a caller-owned SQLite transaction."
        )
    try:
        dbapi_connection = connection.connection.driver_connection
        physically_active = dbapi_connection.in_transaction
        total_changes = dbapi_connection.total_changes
    except (AttributeError, SQLAlchemyError) as error:
        raise AssessmentTransactionError(
            "Could not verify the physical SQLite transaction state."
        ) from error
    if not physically_active:
        raise AssessmentTransactionError(
            "A physical SQLite transaction is required; issue BEGIN IMMEDIATE before prepare."
        )
    transaction = connection.get_transaction()
    if transaction is None:
        raise AssessmentTransactionError(
            "AssessmentFingerprintService requires a caller-owned SQLite transaction."
        )
    return transaction, total_changes


def _verify_transaction_snapshot(
    connection: "Connection", transaction: object, total_changes: int
) -> None:
    if not connection.in_transaction():
        raise AssessmentIntegrityError(
            "Prepared input fingerprint transaction is no longer active."
        )
    try:
        dbapi_connection = connection.connection.driver_connection
        physically_active = dbapi_connection.in_transaction
        current_total_changes = dbapi_connection.total_changes
    except (AttributeError, SQLAlchemyError) as error:
        raise AssessmentIntegrityError(
            "Could not verify prepared input fingerprint transaction state."
        ) from error
    if not physically_active or connection.get_transaction() is not transaction:
        raise AssessmentIntegrityError(
            "Prepared input fingerprint belongs to another transaction."
        )
    if current_total_changes != total_changes:
        raise AssessmentIntegrityError(
            "Assessment state changed after the input fingerprint was prepared."
        )
