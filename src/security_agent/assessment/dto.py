"""Immutable DTOs for prepared vulnerability assessments."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal
from enum import Enum
from math import isfinite
from types import MappingProxyType
from typing import ClassVar, TypeAlias
from uuid import UUID

from security_agent.assessment.exceptions import AssessmentInputValidationError
from security_agent.assessment.status import AssessmentStatus


JSONScalar: TypeAlias = None | bool | int | float | str | Decimal | datetime | date | UUID | Enum
FrozenJSONValue: TypeAlias = (
    JSONScalar | tuple["FrozenJSONValue", ...] | Mapping[str, "FrozenJSONValue"]
)

ASSESSMENT_STATUSES = frozenset(status.value for status in AssessmentStatus)
EVIDENCE_TYPES = frozenset(
    {"inventory_state", "affected_product_claim", "source_revision", "assessment_context"}
)
EVIDENCE_POLARITIES = frozenset(
    {"supports_affected", "supports_not_affected", "neutral", "insufficient"}
)
INPUT_TYPES = frozenset(
    {
        "inventory_component",
        "inventory_component_slot",
        "source_record_revision",
        "vulnerability_source_record",
        "affected_product_extraction",
        "affected_product_claim",
    }
)
COMPONENT_TYPES = frozenset({"operating_system", "nginx"})


def freeze_json(value: object, ancestors: frozenset[int] = frozenset()) -> FrozenJSONValue:
    """Copy JSON-like values into recursively immutable containers."""
    if value is None or type(value) in (bool, int, str):
        return value
    if type(value) is float:
        if not isfinite(value):
            raise AssessmentInputValidationError("JSON floats must be finite.")
        return value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise AssessmentInputValidationError("JSON Decimal values must be finite.")
        return value
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise AssessmentInputValidationError("JSON datetimes must be timezone-aware.")
        return value.astimezone(timezone.utc)
    if isinstance(value, (date, UUID)):
        return value
    if isinstance(value, Enum):
        if not isinstance(value.value, str):
            raise AssessmentInputValidationError("JSON Enum values must be strings.")
        return value

    if isinstance(value, Mapping):
        identity = id(value)
        if identity in ancestors:
            raise AssessmentInputValidationError("JSON values must not contain cycles.")
        nested = ancestors | {identity}
        frozen: dict[str, FrozenJSONValue] = {}
        for key, item in value.items():
            if type(key) is not str:
                raise AssessmentInputValidationError("JSON object keys must be strings.")
            frozen[key] = freeze_json(item, nested)
        return MappingProxyType(frozen)

    if isinstance(value, (list, tuple)):
        identity = id(value)
        if identity in ancestors:
            raise AssessmentInputValidationError("JSON values must not contain cycles.")
        nested = ancestors | {identity}
        return tuple(freeze_json(item, nested) for item in value)

    raise AssessmentInputValidationError(
        "Unsupported JSON value type: {}.".format(type(value).__name__)
    )


def thaw_json(value: FrozenJSONValue) -> object:
    """Return regular dict/list containers while retaining scalar values."""
    if isinstance(value, Mapping):
        return {key: thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [thaw_json(item) for item in value]
    return value


def _require_id(value: object, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise AssessmentInputValidationError("{} must be a positive integer.".format(name))


def _require_text(value: object, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise AssessmentInputValidationError("{} must be non-empty text.".format(name))


@dataclass(frozen=True)
class AssessmentData:
    vulnerability_id: int
    inventory_snapshot_id: int
    status: str
    policy_version: str
    engine_version: str
    engine_build_ref: str | None
    decision_trace: FrozenJSONValue
    reason_code: str
    summary: str
    supersedes_assessment_id: int | None
    evaluated_at: datetime

    def __post_init__(self) -> None:
        _require_id(self.vulnerability_id, "vulnerability_id")
        _require_id(self.inventory_snapshot_id, "inventory_snapshot_id")
        _require_text(self.status, "status")
        if self.status not in ASSESSMENT_STATUSES:
            raise AssessmentInputValidationError("Unsupported Assessment status.")
        for name in ("policy_version", "engine_version", "reason_code", "summary"):
            _require_text(getattr(self, name), name)
        if self.engine_build_ref is not None:
            _require_text(self.engine_build_ref, "engine_build_ref")
        if self.supersedes_assessment_id is not None:
            _require_id(self.supersedes_assessment_id, "supersedes_assessment_id")
        if not isinstance(self.evaluated_at, datetime):
            raise AssessmentInputValidationError("evaluated_at must be a datetime.")
        if self.evaluated_at.tzinfo is None or self.evaluated_at.utcoffset() is None:
            raise AssessmentInputValidationError("evaluated_at must be timezone-aware.")
        object.__setattr__(self, "evaluated_at", self.evaluated_at.astimezone(timezone.utc))
        object.__setattr__(self, "decision_trace", freeze_json(self.decision_trace))


@dataclass(frozen=True)
class InputDraft:
    input_key: str
    selection_reason: str

    input_type: ClassVar[str] = ""

    def __post_init__(self) -> None:
        _require_text(self.input_key, "input_key")
        _require_text(self.selection_reason, "selection_reason")
        if self.input_type not in INPUT_TYPES:
            raise AssessmentInputValidationError("Unsupported Assessment input type.")

    def references(self) -> dict[str, int | None]:
        return {
            "inventory_component_id": getattr(self, "inventory_component_id", None),
            "affected_product_claim_id": getattr(self, "affected_product_claim_id", None),
            "source_record_revision_id": getattr(self, "source_record_revision_id", None),
            "affected_product_extraction_id": getattr(self, "affected_product_extraction_id", None),
            "vulnerability_source_record_id": getattr(self, "vulnerability_source_record_id", None),
        }

    def descriptor(self) -> object | None:
        return thaw_json(self.descriptor_json) if isinstance(self, InventoryComponentSlotInputDraft) else None


@dataclass(frozen=True)
class InventoryComponentInputDraft(InputDraft):
    inventory_component_id: int = 0
    input_type: ClassVar[str] = "inventory_component"

    def __post_init__(self) -> None:
        InputDraft.__post_init__(self)
        _require_id(self.inventory_component_id, "inventory_component_id")


@dataclass(frozen=True)
class InventoryComponentSlotInputDraft(InputDraft):
    component_type: str = ""
    descriptor_json: FrozenJSONValue = None
    input_type: ClassVar[str] = "inventory_component_slot"

    def __post_init__(self) -> None:
        InputDraft.__post_init__(self)
        if not isinstance(self.component_type, str) or self.component_type not in COMPONENT_TYPES:
            raise AssessmentInputValidationError("Unsupported component_type.")
        object.__setattr__(self, "descriptor_json", freeze_json(self.descriptor_json))
        if self.descriptor_json is None:
            raise AssessmentInputValidationError("descriptor_json is required for a component slot.")


@dataclass(frozen=True)
class SourceRecordRevisionInputDraft(InputDraft):
    source_record_revision_id: int = 0
    vulnerability_source_record_id: int = 0
    input_type: ClassVar[str] = "source_record_revision"

    def __post_init__(self) -> None:
        InputDraft.__post_init__(self)
        _require_id(self.source_record_revision_id, "source_record_revision_id")
        _require_id(self.vulnerability_source_record_id, "vulnerability_source_record_id")


@dataclass(frozen=True)
class VulnerabilitySourceRecordInputDraft(InputDraft):
    source_record_revision_id: int = 0
    vulnerability_source_record_id: int = 0
    input_type: ClassVar[str] = "vulnerability_source_record"

    def __post_init__(self) -> None:
        InputDraft.__post_init__(self)
        _require_id(self.source_record_revision_id, "source_record_revision_id")
        _require_id(self.vulnerability_source_record_id, "vulnerability_source_record_id")


@dataclass(frozen=True)
class AffectedProductExtractionInputDraft(InputDraft):
    source_record_revision_id: int = 0
    affected_product_extraction_id: int = 0
    vulnerability_source_record_id: int = 0
    input_type: ClassVar[str] = "affected_product_extraction"

    def __post_init__(self) -> None:
        InputDraft.__post_init__(self)
        _require_id(self.source_record_revision_id, "source_record_revision_id")
        _require_id(self.affected_product_extraction_id, "affected_product_extraction_id")
        _require_id(self.vulnerability_source_record_id, "vulnerability_source_record_id")


@dataclass(frozen=True)
class AffectedProductClaimInputDraft(InputDraft):
    affected_product_claim_id: int = 0
    source_record_revision_id: int = 0
    affected_product_extraction_id: int = 0
    vulnerability_source_record_id: int = 0
    input_type: ClassVar[str] = "affected_product_claim"

    def __post_init__(self) -> None:
        InputDraft.__post_init__(self)
        _require_id(self.affected_product_claim_id, "affected_product_claim_id")
        _require_id(self.source_record_revision_id, "source_record_revision_id")
        _require_id(self.affected_product_extraction_id, "affected_product_extraction_id")
        _require_id(self.vulnerability_source_record_id, "vulnerability_source_record_id")


INPUT_DRAFT_TYPES = (
    InventoryComponentInputDraft,
    InventoryComponentSlotInputDraft,
    SourceRecordRevisionInputDraft,
    VulnerabilitySourceRecordInputDraft,
    AffectedProductExtractionInputDraft,
    AffectedProductClaimInputDraft,
)


@dataclass(frozen=True)
class AssessmentEvidenceDraft:
    input_key: str
    evidence_type: str
    polarity: str
    explanation: str
    details_json: FrozenJSONValue | None = None

    def __post_init__(self) -> None:
        _require_text(self.input_key, "evidence input_key")
        _require_text(self.evidence_type, "evidence_type")
        _require_text(self.polarity, "evidence polarity")
        if self.evidence_type not in EVIDENCE_TYPES:
            raise AssessmentInputValidationError("Unsupported evidence_type.")
        if self.polarity not in EVIDENCE_POLARITIES:
            raise AssessmentInputValidationError("Unsupported evidence polarity.")
        _require_text(self.explanation, "evidence explanation")
        if self.details_json is not None:
            object.__setattr__(self, "details_json", freeze_json(self.details_json))


@dataclass(frozen=True)
class AssessmentDraft:
    assessment: AssessmentData
    inputs: tuple[InputDraft, ...]
    evidence: tuple[AssessmentEvidenceDraft, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.assessment, AssessmentData):
            raise AssessmentInputValidationError("assessment must be AssessmentData.")
        try:
            inputs = tuple(self.inputs)
            evidence = tuple(self.evidence)
        except TypeError as error:
            raise AssessmentInputValidationError("inputs and evidence must be sequences.") from error
        if not inputs or any(not isinstance(item, INPUT_DRAFT_TYPES) for item in inputs):
            raise AssessmentInputValidationError("Draft must contain supported input DTOs.")
        if not evidence or any(not isinstance(item, AssessmentEvidenceDraft) for item in evidence):
            raise AssessmentInputValidationError("Draft must contain at least one Evidence DTO.")
        keys = [item.input_key for item in inputs]
        if len(keys) != len(set(keys)):
            raise AssessmentInputValidationError("input_key values must be unique within a Draft.")
        unknown = {item.input_key for item in evidence} - set(keys)
        if unknown:
            raise AssessmentInputValidationError("Evidence references an unknown input_key.")
        object.__setattr__(self, "inputs", inputs)
        object.__setattr__(self, "evidence", evidence)
