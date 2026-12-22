"""Canonical JSON and database-backed content hashing for Assessment inputs."""

from collections.abc import Mapping, Sequence
from datetime import date, datetime, timezone
from decimal import Decimal
from enum import Enum
from hashlib import sha256
import json
import math
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from security_agent.assessment.dto import (
    AffectedProductClaimInputDraft,
    AffectedProductExtractionInputDraft,
    AssessmentData,
    InventoryComponentInputDraft,
    InventoryComponentSlotInputDraft,
    InputDraft,
    SourceRecordRevisionInputDraft,
    VulnerabilitySourceRecordInputDraft,
    thaw_json,
)
from security_agent.assessment.exceptions import AssessmentHashError, AssessmentIntegrityError
from security_agent.inventory.models import InventoryComponent, InventorySnapshot
from security_agent.sources.models import Source, SourceRecord, SourceRecordRevision
from security_agent.vulnerability.models import (
    ASSESSMENT_INPUT_HASH_SCHEME,
    AffectedProductClaim,
    AffectedProductExtraction,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)


ASSESSMENT_HASH_SCHEME = ASSESSMENT_INPUT_HASH_SCHEME


class CanonicalJSON:
    """Normalize supported values and serialize them deterministically."""

    @classmethod
    def normalize(cls, value: object) -> object:
        return cls._normalize(value, frozenset())

    @classmethod
    def dumps(cls, value: object) -> str:
        try:
            return json.dumps(
                cls.normalize(value),
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            )
        except AssessmentHashError:
            raise
        except (TypeError, ValueError, OverflowError) as error:
            raise AssessmentHashError("Value cannot be serialized as canonical JSON.") from error

    @classmethod
    def bytes(cls, value: object) -> bytes:
        return cls.dumps(value).encode("utf-8")

    @classmethod
    def digest(cls, value: object) -> str:
        return sha256(cls.bytes(value)).hexdigest()

    @classmethod
    def _normalize(cls, value: object, ancestors: frozenset[int]) -> object:
        if isinstance(value, Enum):
            if not isinstance(value.value, str):
                raise AssessmentHashError("Enum values must be strings.")
            return value.value
        if value is None or type(value) in (bool, int, str):
            return value
        if type(value) is float:
            if not math.isfinite(value):
                raise AssessmentHashError("Float values must be finite.")
            return value
        if isinstance(value, Decimal):
            if not value.is_finite():
                raise AssessmentHashError("Decimal values must be finite.")
            if value == 0:
                return "0"
            # Formatting without Decimal.normalize() avoids context precision rounding.
            normalized = format(value, "f")
            if "." in normalized:
                normalized = normalized.rstrip("0").rstrip(".")
            return normalized
        if isinstance(value, datetime):
            if value.tzinfo is None or value.utcoffset() is None:
                raise AssessmentHashError("Datetime values must be timezone-aware.")
            return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
                "+00:00", "Z"
            )
        if isinstance(value, date):
            return value.isoformat()
        if isinstance(value, UUID):
            return str(value)
        if isinstance(value, Mapping):
            identity = id(value)
            if identity in ancestors:
                raise AssessmentHashError("JSON values must not contain cycles.")
            nested = ancestors | {identity}
            normalized: dict[str, object] = {}
            for key, item in value.items():
                if type(key) is not str:
                    raise AssessmentHashError("JSON object keys must be strings.")
                normalized[key] = cls._normalize(item, nested)
            return normalized
        if isinstance(value, (list, tuple)):
            identity = id(value)
            if identity in ancestors:
                raise AssessmentHashError("JSON values must not contain cycles.")
            nested = ancestors | {identity}
            return [cls._normalize(item, nested) for item in value]
        raise AssessmentHashError(
            "Unsupported canonical JSON type: {}.".format(type(value).__name__)
        )


_BATCH_CHUNK_SIZE = 500


def _chunks(values: Sequence[object]):
    for start in range(0, len(values), _BATCH_CHUNK_SIZE):
        yield values[start : start + _BATCH_CHUNK_SIZE]


class InputContentHasher:
    """Hash explicit projections loaded from persisted Stage 1–3 rows."""

    def hash_input(
        self,
        connection: Connection,
        draft: InputDraft,
        assessment: AssessmentData,
    ) -> str:
        projection = self.project(connection, draft, assessment)
        return CanonicalJSON.digest(projection)

    def hash_inputs(
        self,
        connection: Connection,
        drafts: Sequence[InputDraft],
        assessment: AssessmentData,
    ) -> tuple[str, ...]:
        """Hash a draft's inputs using a fixed number of projection queries."""
        drafts = tuple(drafts)
        if not drafts:
            return ()
        prefetched = self._prefetch_projections(connection, drafts, assessment)
        hashes: list[str] = []
        for draft in drafts:
            projection = self._project_prefetched(draft, assessment, prefetched)
            hashes.append(CanonicalJSON.digest(projection))
        return tuple(hashes)

    def _prefetch_projections(
        self,
        connection: Connection,
        drafts: Sequence[InputDraft],
        assessment: AssessmentData,
    ) -> dict[str, object]:
        from security_agent.inventory.models import (
            InventoryAsset,
            InventorySnapshotSeal,
        )

        component = InventoryComponent.__table__
        snapshot = InventorySnapshot.__table__
        asset = InventoryAsset.__table__
        seal = InventorySnapshotSeal.__table__
        revision = SourceRecordRevision.__table__
        record = SourceRecord.__table__
        source = Source.__table__
        evidence = VulnerabilitySourceRecord.__table__
        identifier = VulnerabilityIdentifier.__table__
        extraction = AffectedProductExtraction.__table__
        claim = AffectedProductClaim.__table__

        prefetched: dict[str, object] = {
            "components": {},
            "slot_base": None,
            "slot_present": set(),
            "revisions": {},
            "correlations": {},
            "extractions": {},
            "claim_counts": {},
            "claims": {},
        }

        component_ids = tuple(
            sorted(
                {
                    draft.inventory_component_id
                    for draft in drafts
                    if isinstance(draft, InventoryComponentInputDraft)
                }
            )
        )
        if component_ids:
            components: dict[int, dict[str, object]] = {}
            for chunk in _chunks(component_ids):
                rows = connection.execute(
                    select(
                        component.c.component_type,
                        component.c.presence_state,
                        component.c.distribution_name,
                        component.c.distribution_version,
                        component.c.package_name,
                        component.c.package_id,
                        component.c.package_version,
                        component.c.installation_source,
                        component.c.upstream_version,
                        component.c.source_type,
                        component.c.source_reference,
                        asset.c.asset_key,
                        snapshot.c.revision,
                        component.c.id.label("_row_id"),
                    )
                    .join(snapshot, snapshot.c.id == component.c.snapshot_id)
                    .join(asset, asset.c.id == snapshot.c.asset_id)
                    .where(component.c.id.in_(chunk))
                    .where(component.c.snapshot_id == assessment.inventory_snapshot_id)
                ).mappings()
                for row in rows:
                    values = dict(row)
                    row_id = values.pop("_row_id")
                    components[row_id] = values
            prefetched["components"] = components

        slot_drafts = tuple(
            draft
            for draft in drafts
            if isinstance(draft, InventoryComponentSlotInputDraft)
        )
        if slot_drafts:
            base_row = connection.execute(
                select(asset.c.asset_key, snapshot.c.revision, seal.c.sealed_at)
                .join(snapshot, snapshot.c.asset_id == asset.c.id)
                .join(seal, seal.c.snapshot_id == snapshot.c.id)
                .where(snapshot.c.id == assessment.inventory_snapshot_id)
            ).mappings().one_or_none()
            prefetched["slot_base"] = dict(base_row) if base_row is not None else None
            present: set[str] = set()
            slot_types = tuple(sorted({draft.component_type for draft in slot_drafts}))
            for chunk in _chunks(slot_types):
                present.update(
                    connection.execute(
                        select(component.c.component_type)
                        .where(component.c.snapshot_id == assessment.inventory_snapshot_id)
                        .where(component.c.component_type.in_(chunk))
                    ).scalars()
                )
            prefetched["slot_present"] = present

        revision_ids = tuple(
            sorted(
                {
                    draft.source_record_revision_id
                    for draft in drafts
                    if isinstance(draft, SourceRecordRevisionInputDraft)
                }
            )
        )
        if revision_ids:
            revisions: dict[int, dict[str, object]] = {}
            for chunk in _chunks(revision_ids):
                rows = connection.execute(
                    select(
                        source.c.code.label("source_code"),
                        record.c.external_record_id,
                        revision.c.revision_number,
                        revision.c.content_hash,
                        revision.c.hash_scheme,
                        revision.c.source_published_at,
                        revision.c.source_updated_at,
                        revision.c.source_url,
                        revision.c.observed_at,
                        revision.c.id.label("_row_id"),
                    )
                    .join(record, record.c.source_id == source.c.id)
                    .join(revision, revision.c.source_record_id == record.c.id)
                    .where(revision.c.id.in_(chunk))
                ).mappings()
                for row in rows:
                    values = dict(row)
                    row_id = values.pop("_row_id")
                    revisions[row_id] = values
            prefetched["revisions"] = revisions

        correlation_ids = tuple(
            sorted(
                {
                    draft.vulnerability_source_record_id
                    for draft in drafts
                    if isinstance(
                        draft,
                        (
                            SourceRecordRevisionInputDraft,
                            VulnerabilitySourceRecordInputDraft,
                            AffectedProductExtractionInputDraft,
                            AffectedProductClaimInputDraft,
                        ),
                    )
                }
            )
        )
        if correlation_ids:
            correlations: dict[int, tuple[dict[str, object], int]] = {}
            for chunk in _chunks(correlation_ids):
                rows = connection.execute(
                    select(
                        identifier.c.namespace,
                        identifier.c.value,
                        source.c.code.label("source_code"),
                        record.c.external_record_id,
                        revision.c.revision_number,
                        revision.c.content_hash,
                        revision.c.hash_scheme,
                        evidence.c.id.label("_row_id"),
                        evidence.c.source_record_revision_id.label(
                            "_recorded_revision_id"
                        ),
                    )
                    .join(
                        identifier,
                        identifier.c.id == evidence.c.vulnerability_identifier_id,
                    )
                    .join(revision, revision.c.id == evidence.c.source_record_revision_id)
                    .join(record, record.c.id == revision.c.source_record_id)
                    .join(source, source.c.id == record.c.source_id)
                    .where(evidence.c.id.in_(chunk))
                    .where(evidence.c.vulnerability_id == assessment.vulnerability_id)
                ).mappings()
                for row in rows:
                    values = dict(row)
                    row_id = values.pop("_row_id")
                    recorded_revision_id = values.pop("_recorded_revision_id")
                    correlations[row_id] = (values, recorded_revision_id)
            prefetched["correlations"] = correlations

        extraction_ids = tuple(
            sorted(
                {
                    draft.affected_product_extraction_id
                    for draft in drafts
                    if isinstance(draft, AffectedProductExtractionInputDraft)
                }
            )
        )
        if extraction_ids:
            extractions: dict[int, tuple[dict[str, object], int]] = {}
            for chunk in _chunks(extraction_ids):
                rows = connection.execute(
                    select(
                        extraction.c.extractor_code,
                        extraction.c.extractor_version,
                        extraction.c.status,
                        extraction.c.claims_count,
                        extraction.c.completed_at,
                        source.c.code.label("source_code"),
                        record.c.external_record_id,
                        revision.c.revision_number,
                        revision.c.content_hash,
                        revision.c.hash_scheme,
                        extraction.c.id.label("_row_id"),
                        extraction.c.source_record_revision_id.label(
                            "_recorded_revision_id"
                        ),
                    )
                    .join(
                        revision,
                        revision.c.id == extraction.c.source_record_revision_id,
                    )
                    .join(record, record.c.id == revision.c.source_record_id)
                    .join(source, source.c.id == record.c.source_id)
                    .where(extraction.c.id.in_(chunk))
                ).mappings()
                for row in rows:
                    values = dict(row)
                    row_id = values.pop("_row_id")
                    recorded_revision_id = values.pop("_recorded_revision_id")
                    extractions[row_id] = (values, recorded_revision_id)
            prefetched["extractions"] = extractions

        claim_columns = [
            claim.c.vendor,
            claim.c.product,
            claim.c.vulnerable,
            claim.c.cpe_2_3,
            claim.c.ecosystem,
            claim.c.package_identifier,
            claim.c.version_scheme,
            claim.c.version_expression,
            claim.c.lower_version,
            claim.c.lower_inclusive,
            claim.c.upper_version,
            claim.c.upper_inclusive,
            claim.c.fixed_versions,
            claim.c.source_locator,
            claim.c.configuration_context,
            claim.c.parser_status,
            extraction.c.extractor_code,
            extraction.c.extractor_version,
            extraction.c.status.label("extraction_status"),
            extraction.c.claims_count,
            extraction.c.completed_at,
            source.c.code.label("source_code"),
            record.c.external_record_id,
            revision.c.revision_number,
            revision.c.content_hash,
            revision.c.hash_scheme,
        ]
        claim_ids = tuple(
            sorted(
                {
                    draft.affected_product_claim_id
                    for draft in drafts
                    if isinstance(draft, AffectedProductClaimInputDraft)
                }
            )
        )
        if claim_ids:
            claims: dict[int, tuple[dict[str, object], int, int, int]] = {}
            for chunk in _chunks(claim_ids):
                rows = connection.execute(
                    select(
                        *claim_columns,
                        claim.c.id.label("_row_id"),
                        claim.c.vulnerability_id.label("_recorded_vulnerability_id"),
                        claim.c.source_record_revision_id.label("_recorded_revision_id"),
                        claim.c.extraction_id.label("_recorded_extraction_id"),
                    )
                    .join(extraction, extraction.c.id == claim.c.extraction_id)
                    .join(
                        revision,
                        revision.c.id == claim.c.source_record_revision_id,
                    )
                    .join(record, record.c.id == revision.c.source_record_id)
                    .join(source, source.c.id == record.c.source_id)
                    .where(claim.c.id.in_(chunk))
                ).mappings()
                for row in rows:
                    values = dict(row)
                    row_id = values.pop("_row_id")
                    recorded_vulnerability_id = values.pop("_recorded_vulnerability_id")
                    recorded_revision_id = values.pop("_recorded_revision_id")
                    recorded_extraction_id = values.pop("_recorded_extraction_id")
                    claims[row_id] = (
                        values,
                        recorded_vulnerability_id,
                        recorded_revision_id,
                        recorded_extraction_id,
                    )
            prefetched["claims"] = claims

        claim_count_ids = tuple(
            sorted(
                {
                    draft.affected_product_extraction_id
                    for draft in drafts
                    if isinstance(
                        draft,
                        (
                            AffectedProductExtractionInputDraft,
                            AffectedProductClaimInputDraft,
                        ),
                    )
                }
            )
        )
        if claim_count_ids:
            claim_counts: dict[int, int] = {}
            for chunk in _chunks(claim_count_ids):
                rows = connection.execute(
                    select(claim.c.extraction_id, func.count())
                    .select_from(claim)
                    .where(claim.c.extraction_id.in_(chunk))
                    .group_by(claim.c.extraction_id)
                ).all()
                for extraction_id, count in rows:
                    claim_counts[extraction_id] = count
            prefetched["claim_counts"] = claim_counts

        return prefetched

    @staticmethod
    def _project_prefetched(
        draft: InputDraft,
        assessment: AssessmentData,
        prefetched: dict[str, object],
    ) -> dict[str, object]:
        if isinstance(draft, InventoryComponentInputDraft):
            row = prefetched["components"].get(draft.inventory_component_id)
            if row is None:
                raise AssessmentIntegrityError(
                    "Inventory component does not belong to the assessed Snapshot."
                )
            return dict(row)
        if isinstance(draft, InventoryComponentSlotInputDraft):
            slot_base = prefetched["slot_base"]
            if slot_base is None:
                raise AssessmentIntegrityError(
                    "Inventory component slot requires a sealed Snapshot."
                )
            if draft.component_type in prefetched["slot_present"]:
                raise AssessmentIntegrityError(
                    "The requested component slot is not absent."
                )
            return {
                **slot_base,
                "component_type": draft.component_type,
                "descriptor_json": thaw_json(draft.descriptor_json),
                "component_absent": True,
            }
        if isinstance(draft, SourceRecordRevisionInputDraft):
            revision = prefetched["revisions"].get(draft.source_record_revision_id)
            if revision is None:
                raise AssessmentIntegrityError("SourceRecordRevision does not exist.")
            InputContentHasher._require_prefetched_correlation(draft, prefetched)
            return dict(revision)
        if isinstance(draft, VulnerabilitySourceRecordInputDraft):
            correlation = InputContentHasher._require_prefetched_correlation(
                draft, prefetched
            )
            return dict(correlation)
        if isinstance(draft, AffectedProductExtractionInputDraft):
            extraction = prefetched["extractions"].get(
                draft.affected_product_extraction_id
            )
            if extraction is None or extraction[1] != draft.source_record_revision_id:
                raise AssessmentIntegrityError(
                    "AffectedProductExtraction does not match the supplied Revision."
                )
            row = extraction[0]
            InputContentHasher._require_prefetched_claim_count(
                prefetched,
                draft.affected_product_extraction_id,
                row["claims_count"],
            )
            InputContentHasher._require_prefetched_correlation(draft, prefetched)
            return dict(row)
        if isinstance(draft, AffectedProductClaimInputDraft):
            claim = prefetched["claims"].get(draft.affected_product_claim_id)
            if (
                claim is None
                or claim[1] != assessment.vulnerability_id
                or claim[2] != draft.source_record_revision_id
                or claim[3] != draft.affected_product_extraction_id
            ):
                raise AssessmentIntegrityError(
                    "AffectedProductClaim does not match this Assessment, "
                    "Revision, and Extraction."
                )
            row = claim[0]
            InputContentHasher._require_prefetched_claim_count(
                prefetched,
                draft.affected_product_extraction_id,
                row["claims_count"],
            )
            InputContentHasher._require_prefetched_correlation(draft, prefetched)
            return dict(row)
        raise AssessmentHashError("Unsupported Assessment input DTO.")

    @staticmethod
    def _require_prefetched_correlation(
        draft: InputDraft,
        prefetched: dict[str, object],
    ) -> dict[str, object]:
        correlation = prefetched["correlations"].get(
            draft.vulnerability_source_record_id
        )
        if correlation is None or correlation[1] != draft.source_record_revision_id:
            raise AssessmentIntegrityError(
                "VulnerabilitySourceRecord does not match this Assessment and Revision."
            )
        return correlation[0]

    @staticmethod
    def _require_prefetched_claim_count(
        prefetched: dict[str, object],
        extraction_id: int,
        recorded_count: int,
    ) -> None:
        actual_count = prefetched["claim_counts"].get(extraction_id, 0)
        if actual_count != recorded_count:
            raise AssessmentIntegrityError(
                "AffectedProductExtraction claims_count does not match stored Claims."
            )

    def project(
        self,
        connection: Connection,
        draft: InputDraft,
        assessment: AssessmentData,
    ) -> dict[str, object]:
        if isinstance(draft, InventoryComponentInputDraft):
            return self._component_projection(connection, draft, assessment)
        if isinstance(draft, InventoryComponentSlotInputDraft):
            return self._slot_projection(connection, draft, assessment)
        if isinstance(draft, SourceRecordRevisionInputDraft):
            return self._revision_projection(connection, draft, assessment)
        if isinstance(draft, VulnerabilitySourceRecordInputDraft):
            return self._correlation_projection(connection, draft, assessment)
        if isinstance(draft, AffectedProductExtractionInputDraft):
            return self._extraction_projection(connection, draft, assessment)
        if isinstance(draft, AffectedProductClaimInputDraft):
            return self._claim_projection(connection, draft, assessment)
        raise AssessmentHashError("Unsupported Assessment input DTO.")

    @staticmethod
    def _one(connection: Connection, statement, message: str):
        row = connection.execute(statement).mappings().one_or_none()
        if row is None:
            raise AssessmentIntegrityError(message)
        return row

    def _component_projection(self, connection, draft, assessment):
        component = InventoryComponent.__table__
        snapshot = InventorySnapshot.__table__
        from security_agent.inventory.models import InventoryAsset

        asset = InventoryAsset.__table__
        row = self._one(
            connection,
            select(
                component.c.component_type,
                component.c.presence_state,
                component.c.distribution_name,
                component.c.distribution_version,
                component.c.package_name,
                component.c.package_id,
                component.c.package_version,
                component.c.installation_source,
                component.c.upstream_version,
                component.c.source_type,
                component.c.source_reference,
                asset.c.asset_key,
                snapshot.c.revision,
            )
            .join(snapshot, snapshot.c.id == component.c.snapshot_id)
            .join(asset, asset.c.id == snapshot.c.asset_id)
            .where(component.c.id == draft.inventory_component_id)
            .where(component.c.snapshot_id == assessment.inventory_snapshot_id),
            "Inventory component does not belong to the assessed Snapshot.",
        )
        return dict(row)

    def _slot_projection(self, connection, draft, assessment):
        snapshot = InventorySnapshot.__table__
        from security_agent.inventory.models import InventoryAsset, InventorySnapshotSeal

        asset = InventoryAsset.__table__
        seal = InventorySnapshotSeal.__table__
        row = self._one(
            connection,
            select(asset.c.asset_key, snapshot.c.revision, seal.c.sealed_at)
            .join(snapshot, snapshot.c.asset_id == asset.c.id)
            .join(seal, seal.c.snapshot_id == snapshot.c.id)
            .where(snapshot.c.id == assessment.inventory_snapshot_id),
            "Inventory component slot requires a sealed Snapshot.",
        )
        component = InventoryComponent.__table__
        exists = connection.execute(
            select(component.c.id)
            .where(component.c.snapshot_id == assessment.inventory_snapshot_id)
            .where(component.c.component_type == draft.component_type)
            .limit(1)
        ).scalar_one_or_none()
        if exists is not None:
            raise AssessmentIntegrityError("The requested component slot is not absent.")
        return {
            **dict(row),
            "component_type": draft.component_type,
            "descriptor_json": thaw_json(draft.descriptor_json),
            "component_absent": True,
        }

    def _revision_projection(self, connection, draft, assessment):
        revision = SourceRecordRevision.__table__
        record = SourceRecord.__table__
        source = Source.__table__
        row = self._one(
            connection,
            select(
                source.c.code.label("source_code"),
                record.c.external_record_id,
                revision.c.revision_number,
                revision.c.content_hash,
                revision.c.hash_scheme,
                revision.c.source_published_at,
                revision.c.source_updated_at,
                revision.c.source_url,
                revision.c.observed_at,
            )
            .join(record, record.c.source_id == source.c.id)
            .join(revision, revision.c.source_record_id == record.c.id)
            .where(revision.c.id == draft.source_record_revision_id),
            "SourceRecordRevision does not exist.",
        )
        self._load_correlation(connection, draft, assessment)
        return dict(row)

    def _correlation_projection(self, connection, draft, assessment):
        return self._load_correlation(connection, draft, assessment)

    def _load_correlation(self, connection, draft, assessment):
        evidence = VulnerabilitySourceRecord.__table__
        identifier = VulnerabilityIdentifier.__table__
        revision = SourceRecordRevision.__table__
        record = SourceRecord.__table__
        source = Source.__table__
        row = self._one(
            connection,
            select(
                identifier.c.namespace,
                identifier.c.value,
                source.c.code.label("source_code"),
                record.c.external_record_id,
                revision.c.revision_number,
                revision.c.content_hash,
                revision.c.hash_scheme,
            )
            .join(identifier, identifier.c.id == evidence.c.vulnerability_identifier_id)
            .join(revision, revision.c.id == evidence.c.source_record_revision_id)
            .join(record, record.c.id == revision.c.source_record_id)
            .join(source, source.c.id == record.c.source_id)
            .where(evidence.c.id == draft.vulnerability_source_record_id)
            .where(evidence.c.vulnerability_id == assessment.vulnerability_id)
            .where(evidence.c.source_record_revision_id == draft.source_record_revision_id),
            "VulnerabilitySourceRecord does not match this Assessment and Revision.",
        )
        return dict(row)

    def _extraction_projection(self, connection, draft, assessment):
        extraction = AffectedProductExtraction.__table__
        revision = SourceRecordRevision.__table__
        record = SourceRecord.__table__
        source = Source.__table__
        row = self._one(
            connection,
            select(
                extraction.c.extractor_code,
                extraction.c.extractor_version,
                extraction.c.status,
                extraction.c.claims_count,
                extraction.c.completed_at,
                source.c.code.label("source_code"),
                record.c.external_record_id,
                revision.c.revision_number,
                revision.c.content_hash,
                revision.c.hash_scheme,
            )
            .join(revision, revision.c.id == extraction.c.source_record_revision_id)
            .join(record, record.c.id == revision.c.source_record_id)
            .join(source, source.c.id == record.c.source_id)
            .where(extraction.c.id == draft.affected_product_extraction_id)
            .where(extraction.c.source_record_revision_id == draft.source_record_revision_id),
            "AffectedProductExtraction does not match the supplied Revision.",
        )
        self._validate_claim_count(
            connection, draft.affected_product_extraction_id, row["claims_count"]
        )
        self._load_correlation(connection, draft, assessment)
        return dict(row)

    def _claim_projection(self, connection, draft, assessment):
        claim = AffectedProductClaim.__table__
        extraction = AffectedProductExtraction.__table__
        revision = SourceRecordRevision.__table__
        record = SourceRecord.__table__
        source = Source.__table__
        columns = [
            claim.c.vendor,
            claim.c.product,
            claim.c.vulnerable,
            claim.c.cpe_2_3,
            claim.c.ecosystem,
            claim.c.package_identifier,
            claim.c.version_scheme,
            claim.c.version_expression,
            claim.c.lower_version,
            claim.c.lower_inclusive,
            claim.c.upper_version,
            claim.c.upper_inclusive,
            claim.c.fixed_versions,
            claim.c.source_locator,
            claim.c.configuration_context,
            claim.c.parser_status,
            extraction.c.extractor_code,
            extraction.c.extractor_version,
            extraction.c.status.label("extraction_status"),
            extraction.c.claims_count,
            extraction.c.completed_at,
            source.c.code.label("source_code"),
            record.c.external_record_id,
            revision.c.revision_number,
            revision.c.content_hash,
            revision.c.hash_scheme,
        ]
        row = self._one(
            connection,
            select(*columns)
            .join(extraction, extraction.c.id == claim.c.extraction_id)
            .join(revision, revision.c.id == claim.c.source_record_revision_id)
            .join(record, record.c.id == revision.c.source_record_id)
            .join(source, source.c.id == record.c.source_id)
            .where(claim.c.id == draft.affected_product_claim_id)
            .where(claim.c.vulnerability_id == assessment.vulnerability_id)
            .where(claim.c.source_record_revision_id == draft.source_record_revision_id)
            .where(claim.c.extraction_id == draft.affected_product_extraction_id),
            "AffectedProductClaim does not match this Assessment, Revision, and Extraction.",
        )
        self._validate_claim_count(
            connection, draft.affected_product_extraction_id, row["claims_count"]
        )
        self._load_correlation(connection, draft, assessment)
        return dict(row)

    @staticmethod
    def _validate_claim_count(
        connection: Connection, extraction_id: int, recorded_count: int
    ) -> None:
        claims = AffectedProductClaim.__table__
        actual_count = connection.execute(
            select(func.count())
            .select_from(claims)
            .where(claims.c.extraction_id == extraction_id)
        ).scalar_one()
        if actual_count != recorded_count:
            raise AssessmentIntegrityError(
                "AffectedProductExtraction claims_count does not match stored Claims."
            )
