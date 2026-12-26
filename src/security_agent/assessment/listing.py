"""Read-only listing of stored Assessments for operator inspection.

The listing reads the latest chain-head row per vulnerability in one sealed
Inventory snapshot inside a caller-owned read transaction. It never writes,
creates snapshots or evaluates assessments.
"""

from dataclasses import dataclass
from typing import Sequence

from sqlalchemy import exists, func, select
from sqlalchemy.engine import Connection

from security_agent.assessment.exceptions import AssessmentReadTransactionError
from security_agent.assessment.read_transaction import assessment_read_transaction
from security_agent.assessment.status import AssessmentStatus
from security_agent.inventory.models import InventorySnapshot, InventorySnapshotSeal
from security_agent.vulnerability.models import Assessment, VulnerabilityIdentifier


_STATUS_VALUES = tuple(item.value for item in AssessmentStatus)


class AssessmentListingError(Exception):
    """Raised when an Assessments listing request cannot be satisfied."""


@dataclass(frozen=True)
class AssessmentListingSnapshot:
    """Identity and seal time of the Inventory snapshot being listed."""

    id: int
    revision: int
    sealed_at: str


@dataclass(frozen=True)
class AssessmentListingRow:
    """One chain-head Assessment row shown to the operator."""

    assessment_id: int
    vulnerability_id: int
    cve_id: str | None
    status: str
    reason_code: str
    evaluated_at: str
    summary: str

    @property
    def vulnerability_label(self) -> str:
        """Return the CVE id or a stable fallback label."""
        if self.cve_id:
            return self.cve_id
        return "vulnerability#{}".format(self.vulnerability_id)


@dataclass(frozen=True)
class AssessmentListing:
    """Snapshot header, filtered total and the displayed rows."""

    snapshot: AssessmentListingSnapshot | None
    total: int
    rows: tuple[AssessmentListingRow, ...]


def _validate_request(
    *,
    status: str,
    inventory_snapshot_id: int | None,
    cve_id: str | None,
    reason_code: str | None,
    limit: int,
) -> tuple[str | None, str | None]:
    if status not in _STATUS_VALUES:
        raise ValueError(
            "status must be one of: {}.".format(", ".join(_STATUS_VALUES))
        )
    if inventory_snapshot_id is not None and (
        type(inventory_snapshot_id) is not int or inventory_snapshot_id <= 0
    ):
        raise ValueError("inventory_snapshot_id must be a positive integer.")
    if type(limit) is not int or limit <= 0:
        raise ValueError("limit must be a positive integer.")
    normalized_cve = _optional_filter("cve_id", cve_id)
    normalized_reason = _optional_filter("reason_code", reason_code)
    return normalized_cve, normalized_reason


def _optional_filter(name: str, value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be a non-empty string.".format(name))
    return value.strip()


def _resolve_snapshot(
    connection: Connection, inventory_snapshot_id: int | None
) -> AssessmentListingSnapshot | None:
    snapshot_table = InventorySnapshot.__table__
    seal_table = InventorySnapshotSeal.__table__

    if inventory_snapshot_id is not None:
        row = connection.execute(
            select(
                snapshot_table.c.id,
                snapshot_table.c.revision,
                seal_table.c.sealed_at,
            )
            .select_from(
                snapshot_table.outerjoin(
                    seal_table,
                    seal_table.c.snapshot_id == snapshot_table.c.id,
                )
            )
            .where(snapshot_table.c.id == inventory_snapshot_id)
        ).one_or_none()
        if row is None:
            raise AssessmentListingError(
                "Inventory snapshot {} does not exist.".format(inventory_snapshot_id)
            )
        if row.sealed_at is None:
            raise AssessmentListingError(
                "Inventory snapshot {} is not sealed.".format(inventory_snapshot_id)
            )
        return AssessmentListingSnapshot(
            id=row.id, revision=row.revision, sealed_at=row.sealed_at
        )

    row = connection.execute(
        select(
            snapshot_table.c.id,
            snapshot_table.c.revision,
            seal_table.c.sealed_at,
        )
        .select_from(
            snapshot_table.join(
                seal_table,
                seal_table.c.snapshot_id == snapshot_table.c.id,
            )
        )
        .order_by(snapshot_table.c.revision.desc(), snapshot_table.c.id.desc())
        .limit(1)
    ).one_or_none()
    if row is None:
        return None
    return AssessmentListingSnapshot(
        id=row.id, revision=row.revision, sealed_at=row.sealed_at
    )


def list_assessments(
    connection: Connection,
    *,
    status: str = AssessmentStatus.AFFECTED.value,
    inventory_snapshot_id: int | None = None,
    cve_id: str | None = None,
    reason_code: str | None = None,
    limit: int = 100,
) -> AssessmentListing:
    """List chain-head Assessments for one sealed Inventory snapshot.

    With ``inventory_snapshot_id`` omitted the latest sealed snapshot by
    revision is used; when none exists a listing with ``snapshot=None`` is
    returned. An explicitly requested snapshot that is missing or unsealed
    raises :class:`AssessmentListingError`.
    """
    normalized_cve, normalized_reason = _validate_request(
        status=status,
        inventory_snapshot_id=inventory_snapshot_id,
        cve_id=cve_id,
        reason_code=reason_code,
        limit=limit,
    )
    try:
        with assessment_read_transaction(connection) as read_connection:
            snapshot = _resolve_snapshot(read_connection, inventory_snapshot_id)
            if snapshot is None:
                return AssessmentListing(snapshot=None, total=0, rows=())
            return _query_listing(
                read_connection,
                snapshot=snapshot,
                status=status,
                cve_id=normalized_cve,
                reason_code=normalized_reason,
                limit=limit,
            )
    except AssessmentReadTransactionError as error:
        raise AssessmentListingError(str(error)) from error


def _query_listing(
    connection: Connection,
    *,
    snapshot: AssessmentListingSnapshot,
    status: str,
    cve_id: str | None,
    reason_code: str | None,
    limit: int,
) -> AssessmentListing:
    assessment = Assessment.__table__
    successor = assessment.alias("successor_assessment")
    identifier = VulnerabilityIdentifier.__table__

    conditions = [
        assessment.c.inventory_snapshot_id == snapshot.id,
        assessment.c.status == status,
        ~exists(
            select(1)
            .select_from(successor)
            .where(successor.c.supersedes_assessment_id == assessment.c.id)
        ),
    ]
    if reason_code is not None:
        conditions.append(assessment.c.reason_code == reason_code)
    if cve_id is not None:
        conditions.append(
            exists(
                select(1)
                .select_from(identifier)
                .where(
                    identifier.c.vulnerability_id == assessment.c.vulnerability_id,
                    identifier.c.namespace == "cve",
                    identifier.c.value == cve_id,
                )
            )
        )

    total = connection.execute(
        select(func.count()).select_from(assessment).where(*conditions)
    ).scalar_one()
    cve_label = (
        select(identifier.c.value)
        .where(
            identifier.c.vulnerability_id == assessment.c.vulnerability_id,
            identifier.c.namespace == "cve",
        )
        .order_by(identifier.c.id.asc())
        .limit(1)
        .scalar_subquery()
    )
    rows: Sequence = connection.execute(
        select(
            assessment.c.id,
            assessment.c.vulnerability_id,
            cve_label.label("cve_id"),
            assessment.c.status,
            assessment.c.reason_code,
            assessment.c.evaluated_at,
            assessment.c.summary,
        )
        .where(*conditions)
        .order_by(assessment.c.id.asc())
        .limit(limit)
    ).all()

    return AssessmentListing(
        snapshot=snapshot,
        total=total,
        rows=tuple(
            AssessmentListingRow(
                assessment_id=row.id,
                vulnerability_id=row.vulnerability_id,
                cve_id=row.cve_id,
                status=row.status,
                reason_code=row.reason_code,
                evaluated_at=row.evaluated_at,
                summary=row.summary,
            )
            for row in rows
        ),
    )


__all__ = [
    "AssessmentListing",
    "AssessmentListingError",
    "AssessmentListingRow",
    "AssessmentListingSnapshot",
    "list_assessments",
]
