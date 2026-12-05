"""Typed source provenance and semantics for a selected Claim."""

from dataclasses import dataclass

from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole,
    ExtractorCoverageResult,
)


@dataclass(frozen=True)
class ClaimSourceContext:
    """Source role and exact provenance attached to one selected Claim."""

    selected_claim: SelectedClaim
    source_code: str
    revision_number: int
    extractor_code: str
    extractor_version: str
    semantic_role: ClaimSemanticRole

    def __post_init__(self) -> None:
        if not isinstance(self.selected_claim, SelectedClaim):
            raise TypeError("selected_claim must be a SelectedClaim.")
        for name in ("source_code", "extractor_code", "extractor_version"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError("{} must be non-empty text.".format(name))
        if type(self.revision_number) is not int or self.revision_number <= 0:
            raise ValueError("revision_number must be a positive integer.")
        if not isinstance(self.semantic_role, ClaimSemanticRole):
            raise TypeError("semantic_role must be a ClaimSemanticRole.")

    @property
    def claim_id(self) -> int:
        return self.selected_claim.claim_id

    @property
    def vulnerability_id(self) -> int:
        return self.selected_claim.vulnerability_id

    @property
    def source_record_id(self) -> int:
        return self.selected_claim.source_record_id

    @property
    def source_record_revision_id(self) -> int:
        return self.selected_claim.source_record_revision_id

    @property
    def extraction_id(self) -> int:
        return self.selected_claim.extraction_id

    @property
    def product_identity(self) -> tuple[str | None, str | None, str | None, str | None, str | None]:
        claim = self.selected_claim.claim
        return (
            claim.vendor,
            claim.product,
            claim.cpe_2_3,
            claim.ecosystem,
            claim.package_identifier,
        )

    @property
    def potentially_significant(self) -> bool:
        return self.semantic_role in (
            ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
            ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION,
        )

    @property
    def can_establish_applicability(self) -> bool:
        """Whether the source role permits this Claim to contribute applicability."""
        return self.semantic_role is ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION

    @classmethod
    def from_coverage(
        cls,
        selected_claim: SelectedClaim,
        coverage_entry: ExtractorCoverageResult,
    ) -> "ClaimSourceContext":
        """Build context only when the Claim is in the exact selected entry."""
        if not isinstance(coverage_entry, ExtractorCoverageResult):
            raise TypeError("coverage_entry must be an ExtractorCoverageResult.")
        expectation = coverage_entry.expectation
        if (
            not coverage_entry.selection_complete
            or selected_claim not in coverage_entry.selected_claims
            or selected_claim.source_record_id != expectation.source_record_id
            or selected_claim.source_record_revision_id != expectation.latest_revision_id
            or selected_claim.extraction_id != coverage_entry.selected_extraction_id
            or expectation.semantic_role is None
            or expectation.extractor_code is None
            or expectation.extractor_version is None
        ):
            raise ValueError("Claim does not match a completed exact coverage entry.")
        return cls(
            selected_claim=selected_claim,
            source_code=expectation.source_code,
            revision_number=expectation.latest_revision_number,
            extractor_code=expectation.extractor_code,
            extractor_version=expectation.extractor_version,
            semantic_role=expectation.semantic_role,
        )


__all__ = ["ClaimSourceContext"]
