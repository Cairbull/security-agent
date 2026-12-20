"""Assessment state receipts: canonical manifests, insertion and validation.

A receipt records, per persisted Assessment, the exact state the assessment
depended on: one version token per logical state owner. The manifest covers
every owner in the assessment scope — the Vulnerability, its sealed
InventorySnapshot and its InventoryAsset, plus every correlated source record
and its Source, including records whose Claims/Extractions were not selected
into the draft — so later state changes to unselected evidence invalidate the
receipt as well.

Stage 1 writes and validates receipts only; it never skips or prefilters an
Assessment. Validation compares a stored receipt against the current state
and the current runtime semantics identity.
"""

from collections.abc import Mapping
from dataclasses import dataclass
import json

from sqlalchemy import insert, select
from sqlalchemy.engine import Connection

from security_agent.assessment.exceptions import AssessmentIntegrityError
from security_agent.assessment.hashing import CanonicalJSON
from security_agent.assessment.semantics_identity import get_semantics_identity
from security_agent.inventory.models import InventorySnapshot, utc_timestamp
from security_agent.sources.models import SourceRecord
from security_agent.vulnerability.models import (
    ASSESSMENT_STATE_SCHEMA_VERSION,
    AssessmentStateReceipt,
    AssessmentStateVersion,
    VulnerabilitySourceRecord,
)


ASSESSMENT_STATE_MANIFEST_SCHEME = "sa-assessment-state-manifest-v1"

# Stable validation reason codes.
REASON_MANIFEST_DIGEST_MISMATCH = "manifest_digest_mismatch"
REASON_STATE_MANIFEST_CHANGED = "state_manifest_changed"
REASON_SCOPE_UNAVAILABLE = "scope_unavailable"
REASON_SEMANTICS_IDENTITY_CHANGED = "semantics_identity_changed"


@dataclass(frozen=True)
class ManifestOwner:
    """One state owner the Assessment depended on, with its recorded version."""

    owner_type: str
    owner_id: int
    version: int


@dataclass(frozen=True)
class AssessmentStateManifest:
    """Canonical, deterministic description of the assessed state scope."""

    vulnerability_id: int
    inventory_snapshot_id: int
    owners: tuple[ManifestOwner, ...]

    def canonical_payload(self) -> dict:
        return {
            "scheme": ASSESSMENT_STATE_MANIFEST_SCHEME,
            "vulnerability_id": self.vulnerability_id,
            "inventory_snapshot_id": self.inventory_snapshot_id,
            "owners": [
                {
                    "owner_id": owner.owner_id,
                    "owner_type": owner.owner_type,
                    "version": owner.version,
                }
                for owner in self.owners
            ],
        }

    def canonical_json(self) -> str:
        return CanonicalJSON.dumps(self.canonical_payload())

    def digest(self) -> str:
        return CanonicalJSON.digest(self.canonical_payload())


@dataclass(frozen=True)
class OwnerChange:
    """One recorded owner whose state no longer matches the receipt.

    ``recorded_version`` is None when the owner is newly listed (not present
    in the stored receipt); ``current_version`` is None when the owner is no
    longer part of the current state (for example an uncorrelated source
    record).
    """

    owner_type: str
    owner_id: int
    recorded_version: int | None
    current_version: int | None


@dataclass(frozen=True)
class ReceiptValidationResult:
    """Outcome of comparing one stored receipt with the current state."""

    valid: bool
    reasons: tuple[str, ...]
    changed_owners: tuple[OwnerChange, ...]


class AssessmentStateReceiptService:
    """Build, store and validate Assessment state receipts.

    Every method reads and writes through the caller-provided connection and
    never opens or commits a transaction.
    """

    def build_manifest(
        self,
        connection: Connection,
        *,
        vulnerability_id: int,
        inventory_snapshot_id: int,
    ) -> AssessmentStateManifest:
        """Describe the full state scope of one assessment, fail-closed.

        Every required owner must have a version row; a missing row raises
        ``AssessmentIntegrityError`` instead of producing a partial manifest.
        """
        snapshot_table = InventorySnapshot.__table__
        asset_id = connection.execute(
            select(snapshot_table.c.asset_id).where(
                snapshot_table.c.id == inventory_snapshot_id
            )
        ).scalar_one_or_none()
        if asset_id is None:
            raise AssessmentIntegrityError(
                "Assessment state manifest requires an existing InventorySnapshot."
            )

        correlation_table = VulnerabilitySourceRecord.__table__
        source_record_table = SourceRecord.__table__
        correlated = connection.execute(
            select(
                correlation_table.c.source_record_id,
                source_record_table.c.source_id,
            )
            .join(
                source_record_table,
                source_record_table.c.id == correlation_table.c.source_record_id,
            )
            .where(correlation_table.c.vulnerability_id == vulnerability_id)
            .order_by(correlation_table.c.source_record_id)
        ).all()
        correlated_records = tuple(dict.fromkeys(int(row[0]) for row in correlated))
        correlated_sources = tuple(sorted({int(row[1]) for row in correlated}))

        required: list[tuple[str, int]] = [
            ("vulnerability", vulnerability_id),
            ("inventory_snapshot", inventory_snapshot_id),
            ("inventory_asset", int(asset_id)),
        ]
        required.extend(("source_record", item) for item in correlated_records)
        required.extend(("source", item) for item in correlated_sources)
        versions = self._load_versions(connection, required)

        owners = tuple(
            sorted(
                (
                    ManifestOwner(owner_type, owner_id, versions[(owner_type, owner_id)])
                    for owner_type, owner_id in required
                ),
                key=lambda owner: (owner.owner_type, owner.owner_id),
            )
        )
        return AssessmentStateManifest(
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
            owners=owners,
        )

    def insert_receipt(
        self,
        connection: Connection,
        *,
        assessment_id: int,
        vulnerability_id: int,
        inventory_snapshot_id: int,
        semantics_digest: str,
    ) -> int:
        """Insert the receipt for one assessment and return its id.

        The receipt and the manifest it records are written atomically with
        the Assessment inside the caller's transaction.
        """
        manifest = self.build_manifest(
            connection,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
        )
        table = AssessmentStateReceipt.__table__
        return connection.execute(
            insert(table)
            .values(
                assessment_id=assessment_id,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=inventory_snapshot_id,
                schema_version=ASSESSMENT_STATE_SCHEMA_VERSION,
                semantics_digest=semantics_digest,
                manifest_json=manifest.canonical_json(),
                manifest_digest=manifest.digest(),
                created_at=utc_timestamp(),
            )
            .returning(table.c.id)
        ).scalar_one()

    def validate_receipt(
        self, connection: Connection, receipt: Mapping
    ) -> ReceiptValidationResult:
        """Compare one stored receipt row (mapping) with the current state.

        The receipt is considered valid only when its manifest digest is
        self-consistent, its state manifest still matches the current state
        of every recorded owner, and the stored semantics identity equals the
        current runtime identity.
        """
        recorded_digest = str(receipt["manifest_digest"])
        recorded_manifest_json = str(receipt["manifest_json"])
        recorded_semantics = str(receipt["semantics_digest"])

        reasons: list[str] = []
        changed_owners: list[OwnerChange] = []

        try:
            recorded_payload = json.loads(recorded_manifest_json)
        except ValueError:
            recorded_payload = None
        if (
            not isinstance(recorded_payload, dict)
            or CanonicalJSON.digest(recorded_payload) != recorded_digest
        ):
            reasons.append(REASON_MANIFEST_DIGEST_MISMATCH)

        try:
            current = self.build_manifest(
                connection,
                vulnerability_id=int(receipt["vulnerability_id"]),
                inventory_snapshot_id=int(receipt["inventory_snapshot_id"]),
            )
        except AssessmentIntegrityError:
            reasons.append(REASON_SCOPE_UNAVAILABLE)
            current = None

        recorded_owners: dict[tuple[str, int], int] = {}
        if isinstance(recorded_payload, dict):
            entries = recorded_payload.get("owners")
            if not isinstance(entries, list):
                reasons.append(REASON_MANIFEST_DIGEST_MISMATCH)
                entries = []
            for item in entries:
                try:
                    recorded_owners[
                        (str(item["owner_type"]), int(item["owner_id"]))
                    ] = int(item["version"])
                except (KeyError, TypeError, ValueError):
                    reasons.append(REASON_MANIFEST_DIGEST_MISMATCH)

        if current is not None:
            current_versions = {
                (owner.owner_type, owner.owner_id): owner.version
                for owner in current.owners
            }
            if current.canonical_json() != recorded_manifest_json:
                reasons.append(REASON_STATE_MANIFEST_CHANGED)
            for key in sorted(set(recorded_owners) | set(current_versions)):
                recorded = recorded_owners.get(key)
                current_version = current_versions.get(key)
                if recorded != current_version:
                    changed_owners.append(
                        OwnerChange(key[0], key[1], recorded, current_version)
                    )

        if recorded_semantics != get_semantics_identity():
            reasons.append(REASON_SEMANTICS_IDENTITY_CHANGED)

        return ReceiptValidationResult(
            valid=not reasons,
            reasons=tuple(dict.fromkeys(reasons)),
            changed_owners=tuple(changed_owners),
        )

    @staticmethod
    def _load_versions(
        connection: Connection, required: list[tuple[str, int]]
    ) -> dict[tuple[str, int], int]:
        table = AssessmentStateVersion.__table__
        versions: dict[tuple[str, int], int] = {}
        by_owner_type: dict[str, set[int]] = {}
        for owner_type, owner_id in required:
            by_owner_type.setdefault(owner_type, set()).add(owner_id)
        for owner_type, owner_ids in by_owner_type.items():
            rows = connection.execute(
                select(table.c.owner_id, table.c.version).where(
                    table.c.owner_type == owner_type,
                    table.c.owner_id.in_(sorted(owner_ids)),
                )
            ).all()
            for owner_id, version in rows:
                versions[(owner_type, int(owner_id))] = int(version)
        missing = sorted(
            "{}/{}".format(owner_type, owner_id)
            for owner_type, owner_id in required
            if (owner_type, owner_id) not in versions
        )
        if missing:
            raise AssessmentIntegrityError(
                "Missing assessment state version rows: {}.".format(", ".join(missing))
            )
        return versions