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
import inspect
import json

from sqlalchemy import and_, insert, or_, select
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


class ParsedReceiptManifest:
    """Parsed receipt manifest payload with lazy, single-evaluation digest.

    Parsing is shared by receipt validation, stored-result integrity and
    shadow validation; each caller keeps its own validation rules and reason
    codes while the JSON decode (and, when required, canonical digest) runs
    only once per validation pass.
    """

    def __init__(self, receipt: Mapping) -> None:
        self.manifest_digest = str(receipt["manifest_digest"])
        self.manifest_json = str(receipt["manifest_json"])
        try:
            decoded = json.loads(self.manifest_json)
        except ValueError:
            decoded = None
        self.payload: dict | None = decoded if isinstance(decoded, dict) else None
        self._digest_matches: bool | None = None

    def digest_matches(self) -> bool:
        if self.payload is None:
            return False
        if self._digest_matches is None:
            self._digest_matches = (
                CanonicalJSON.digest(self.payload) == self.manifest_digest
            )
        return self._digest_matches


def parse_receipt_manifest(receipt: Mapping) -> ParsedReceiptManifest:
    return ParsedReceiptManifest(receipt)


def coerce_recorded_owner(item: object) -> tuple[str, int, int] | None:
    """Parse one manifest owners entry, returning None when malformed."""
    try:
        owner_type = str(item["owner_type"])
        owner_id = int(item["owner_id"])
        version = int(item["version"])
    except (KeyError, TypeError, ValueError):
        return None
    return owner_type, owner_id, version


class ReceiptStateCache:
    """Single-validation read cache for receipt state on one connection.

    An instance never outlives one validation pass on one caller-owned
    transaction; it only avoids repeating identical state reads (such as the
    snapshot's asset id) within that pass.
    """

    def __init__(self, connection: Connection) -> None:
        self._connection = connection
        self._snapshot_asset_ids: dict[int, int | None] = {}

    def snapshot_asset_id(self, inventory_snapshot_id: int) -> int | None:
        if inventory_snapshot_id not in self._snapshot_asset_ids:
            snapshot_table = InventorySnapshot.__table__
            asset_id = self._connection.execute(
                select(snapshot_table.c.asset_id).where(
                    snapshot_table.c.id == inventory_snapshot_id
                )
            ).scalar_one_or_none()
            self._snapshot_asset_ids[inventory_snapshot_id] = (
                None if asset_id is None else int(asset_id)
            )
        return self._snapshot_asset_ids[inventory_snapshot_id]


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
        state: ReceiptStateCache | None = None,
    ) -> AssessmentStateManifest:
        """Describe the full state scope of one assessment, fail-closed.

        Every required owner must have a version row; a missing row raises
        ``AssessmentIntegrityError`` instead of producing a partial manifest.
        """
        snapshot_table = InventorySnapshot.__table__
        if state is not None:
            asset_id = state.snapshot_asset_id(inventory_snapshot_id)
        else:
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
        self,
        connection: Connection,
        receipt: Mapping,
        *,
        parsed_manifest: ParsedReceiptManifest | None = None,
        state: ReceiptStateCache | None = None,
    ) -> ReceiptValidationResult:
        """Compare one stored receipt row (mapping) with the current state.

        The receipt is considered valid only when its manifest digest is
        self-consistent, its state manifest still matches the current state
        of every recorded owner, and the stored semantics identity equals the
        current runtime identity.
        """
        recorded_manifest_json = str(receipt["manifest_json"])
        recorded_semantics = str(receipt["semantics_digest"])
        parsed = parsed_manifest or parse_receipt_manifest(receipt)

        reasons: list[str] = []
        changed_owners: list[OwnerChange] = []

        recorded_payload = parsed.payload
        if not parsed.digest_matches():
            reasons.append(REASON_MANIFEST_DIGEST_MISMATCH)

        try:
            current = self.build_manifest(
                connection,
                vulnerability_id=int(receipt["vulnerability_id"]),
                inventory_snapshot_id=int(receipt["inventory_snapshot_id"]),
                state=state,
            )
        except AssessmentIntegrityError:
            reasons.append(REASON_SCOPE_UNAVAILABLE)
            current = None

        recorded_owners: dict[tuple[str, int], int] = {}
        if recorded_payload is not None:
            entries = recorded_payload.get("owners")
            if not isinstance(entries, list):
                reasons.append(REASON_MANIFEST_DIGEST_MISMATCH)
                entries = []
            for item in entries:
                parsed_owner = coerce_recorded_owner(item)
                if parsed_owner is None:
                    reasons.append(REASON_MANIFEST_DIGEST_MISMATCH)
                else:
                    recorded_owners[
                        (parsed_owner[0], parsed_owner[1])
                    ] = parsed_owner[2]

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
        if by_owner_type:
            rows = connection.execute(
                select(
                    table.c.owner_type,
                    table.c.owner_id,
                    table.c.version,
                ).where(
                    or_(
                        *(
                            and_(
                                table.c.owner_type == owner_type,
                                table.c.owner_id.in_(sorted(owner_ids)),
                            )
                            for owner_type, owner_ids in by_owner_type.items()
                        )
                    )
                )
            ).all()
            for owner_type, owner_id, version in rows:
                versions[(str(owner_type), int(owner_id))] = int(version)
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


def validate_receipt_with_state(
    service: AssessmentStateReceiptService,
    connection: Connection,
    receipt: Mapping,
    *,
    parsed_manifest: ParsedReceiptManifest | None = None,
    state: ReceiptStateCache | None = None,
) -> ReceiptValidationResult:
    """Validate a receipt through a service, reusing parsed state when supported.

    Injected receipt-service implementations keep the original two-argument
    contract; the cached-state fast path is used only when the service's
    ``validate_receipt`` accepts the optional cache keyword arguments.
    """
    method = getattr(type(service), "validate_receipt", None)
    accepts_state = False
    if method is not None:
        try:
            parameters = inspect.signature(method).parameters
        except (TypeError, ValueError):
            parameters = {}
        accepts_state = "parsed_manifest" in parameters and "state" in parameters
    if accepts_state:
        return service.validate_receipt(
            connection,
            receipt,
            parsed_manifest=parsed_manifest,
            state=state,
        )
    return service.validate_receipt(connection, receipt)