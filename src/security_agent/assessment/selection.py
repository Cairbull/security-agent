"""Immutable value objects returned by Claim Selection."""

from dataclasses import dataclass
from enum import StrEnum

from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
)


class SelectionStatus(StrEnum):
    SELECTED = "selected"
    COMPLETED_EMPTY = "completed_empty"
    MISSING_EXTRACTION = "missing_extraction"


class SelectionReason(StrEnum):
    EXTRACTION_SELECTED = "extraction_selected_for_latest_revision"
    EXTRACTION_COMPLETED_EMPTY = "extraction_completed_with_zero_claims"
    EXTRACTION_MISSING = "extraction_missing_for_latest_revision"
    # The extraction completed with Claims, but an active ecosystem filter
    # excluded every stored Claim (for example, claims from another release).
    EXTRACTION_NO_MATCHING_ECOSYSTEM_CLAIMS = (
        "extraction_completed_with_no_matching_ecosystem_claims"
    )
    # The extraction completed with Claims, but an active product scope
    # excluded every stored Claim (for example, packages the Inventory does
    # not track).
    EXTRACTION_NO_MATCHING_PRODUCT_CLAIMS = (
        "extraction_completed_with_no_matching_product_claims"
    )


def _require_positive_id(value: object, field: str) -> None:
    if type(value) is not int or value <= 0:
        raise ValueError("{} must be a positive integer.".format(field))


@dataclass(frozen=True)
class SelectedClaim:
    """A persisted Claim's identity and source-independent immutable content."""

    claim_id: int
    vulnerability_id: int
    source_record_id: int
    source_record_revision_id: int
    extraction_id: int
    claim: AffectedProductClaimDraft

    def __post_init__(self) -> None:
        for name in (
            "claim_id",
            "vulnerability_id",
            "source_record_id",
            "source_record_revision_id",
            "extraction_id",
        ):
            _require_positive_id(getattr(self, name), name)
        if not isinstance(self.claim, AffectedProductClaimDraft):
            raise TypeError("claim must be an AffectedProductClaimDraft.")


@dataclass(frozen=True)
class SourceRecordSelectionResult:
    """Selection state for one SourceRecord and its latest observed Revision."""

    source_record_id: int
    latest_revision_id: int
    latest_revision_number: int
    selected_extraction_id: int | None
    selection_status: SelectionStatus
    selection_reason: SelectionReason
    selected_claims: tuple[SelectedClaim, ...]
    selection_complete: bool
    has_current_claims: bool

    def __post_init__(self) -> None:
        _require_positive_id(self.source_record_id, "source_record_id")
        _require_positive_id(self.latest_revision_id, "latest_revision_id")
        _require_positive_id(self.latest_revision_number, "latest_revision_number")
        if self.selected_extraction_id is not None:
            _require_positive_id(self.selected_extraction_id, "selected_extraction_id")
        if not isinstance(self.selection_status, SelectionStatus):
            raise TypeError("selection_status must be a SelectionStatus.")
        if not isinstance(self.selection_reason, SelectionReason):
            raise TypeError("selection_reason must be a SelectionReason.")
        try:
            claims = tuple(self.selected_claims)
        except TypeError as error:
            raise TypeError("selected_claims must be a sequence.") from error
        if any(not isinstance(item, SelectedClaim) for item in claims):
            raise TypeError("selected_claims must contain SelectedClaim values.")
        claims = tuple(
            sorted(claims, key=lambda item: (item.claim.source_locator, item.claim_id))
        )
        object.__setattr__(self, "selected_claims", claims)
        if any(
            item.source_record_id != self.source_record_id
            or item.source_record_revision_id != self.latest_revision_id
            or item.extraction_id != self.selected_extraction_id
            for item in claims
        ):
            raise ValueError(
                "selected_claims must belong to this record, revision, and extraction."
            )

        if type(self.selection_complete) is not bool or type(self.has_current_claims) is not bool:
            raise TypeError("selection_complete and has_current_claims must be bools.")
        if self.has_current_claims != bool(claims):
            raise ValueError("has_current_claims must agree with selected_claims.")

        if self.selection_status is SelectionStatus.MISSING_EXTRACTION:
            if (
                self.selected_extraction_id is not None
                or claims
                or self.selection_complete
                or self.selection_reason is not SelectionReason.EXTRACTION_MISSING
            ):
                raise ValueError("missing_extraction result has inconsistent fields.")
        elif self.selection_status is SelectionStatus.COMPLETED_EMPTY:
            if (
                self.selected_extraction_id is None
                or claims
                or not self.selection_complete
                or self.selection_reason
                not in (
                    SelectionReason.EXTRACTION_COMPLETED_EMPTY,
                    SelectionReason.EXTRACTION_NO_MATCHING_ECOSYSTEM_CLAIMS,
                    SelectionReason.EXTRACTION_NO_MATCHING_PRODUCT_CLAIMS,
                )
            ):
                raise ValueError("completed_empty result has inconsistent fields.")
        elif (
            self.selected_extraction_id is None
            or not self.selection_complete
            or self.selection_reason is not SelectionReason.EXTRACTION_SELECTED
        ):
            raise ValueError("selected result has inconsistent fields.")


@dataclass(frozen=True)
class ClaimSelectionResult:
    """Complete, deterministic Claim Selection result for one Vulnerability."""

    vulnerability_id: int
    extractor_code: str
    extractor_version: str
    source_records: tuple[SourceRecordSelectionResult, ...]
    selection_complete: bool
    has_current_claims: bool

    def __post_init__(self) -> None:
        _require_positive_id(self.vulnerability_id, "vulnerability_id")
        for name in ("extractor_code", "extractor_version"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError("{} must be non-empty text.".format(name))
        try:
            source_records = tuple(self.source_records)
        except TypeError as error:
            raise TypeError("source_records must be a sequence.") from error
        if any(not isinstance(item, SourceRecordSelectionResult) for item in source_records):
            raise TypeError(
                "source_records must contain SourceRecordSelectionResult values."
            )
        if len({item.source_record_id for item in source_records}) != len(source_records):
            raise ValueError("source_record_id values must be unique in a selection result.")
        source_records = tuple(sorted(source_records, key=lambda item: item.source_record_id))
        if any(
            claim.vulnerability_id != self.vulnerability_id
            for item in source_records
            for claim in item.selected_claims
        ):
            raise ValueError("selected Claims must belong to the selected Vulnerability.")
        object.__setattr__(self, "source_records", source_records)
        if type(self.selection_complete) is not bool or type(self.has_current_claims) is not bool:
            raise TypeError("selection_complete and has_current_claims must be bools.")
        if self.selection_complete != all(item.selection_complete for item in source_records):
            raise ValueError("selection_complete must agree with per-record results.")
        if self.has_current_claims != any(item.has_current_claims for item in source_records):
            raise ValueError("has_current_claims must agree with per-record results.")

    @property
    def selected_claims(self) -> tuple[SelectedClaim, ...]:
        """Return selected Claims in deterministic SourceRecord/locator order."""
        return tuple(claim for item in self.source_records for claim in item.selected_claims)
