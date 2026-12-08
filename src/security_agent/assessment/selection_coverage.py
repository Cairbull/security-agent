"""Aggregate explicit extractor expectations with Claim Selection results."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Sequence

from security_agent.assessment.claim_evaluation import ClaimOutcome
from security_agent.assessment.selection import (
    ClaimSelectionResult,
    SelectedClaim,
    SelectionStatus,
)


class ClaimSemanticRole(StrEnum):
    PRODUCT_VERSION_APPLICABILITY_ASSERTION = "product_version_applicability_assertion"
    CONTEXTUAL_EVIDENCE = "contextual_evidence"
    UNSUPPORTED_APPLICABILITY_ASSERTION = "unsupported_applicability_assertion"


class ExtractorApplicability(StrEnum):
    APPLICABLE = "applicable"
    INAPPLICABLE = "inapplicable"
    UNRESOLVED = "unresolved"


class SelectionCoverageStatus(StrEnum):
    SELECTED = "selected"
    COMPLETED_EMPTY = "completed_empty"
    MISSING_EXTRACTION = "missing_extraction"
    INAPPLICABLE = "inapplicable"
    INCOMPLETE = "incomplete"


class CoverageSignificance(StrEnum):
    NONE = "none"
    CONTEXTUAL_GAP = "contextual_gap"
    SIGNIFICANT_APPLICABILITY_GAP = "significant_applicability_gap"


@dataclass(frozen=True)
class SourceExtractorExpectation:
    """Versioned, explicit expectation for one SourceRecord/extractor pair."""

    source_record_id: int
    source_code: str
    latest_revision_id: int
    latest_revision_number: int
    applicability: ExtractorApplicability
    extractor_code: str | None
    extractor_version: str | None
    semantic_role: ClaimSemanticRole | None

    def __post_init__(self) -> None:
        _positive(self.source_record_id, "source_record_id")
        _text(self.source_code, "source_code")
        _positive(self.latest_revision_id, "latest_revision_id")
        _positive(self.latest_revision_number, "latest_revision_number")
        if not isinstance(self.applicability, ExtractorApplicability):
            raise TypeError("applicability must be an ExtractorApplicability.")
        if (self.extractor_code is None) != (self.extractor_version is None):
            raise ValueError("unresolved extractor identity must be wholly present or absent.")
        if self.extractor_code is not None:
            _text(self.extractor_code, "extractor_code")
            _text(self.extractor_version, "extractor_version")
        if self.applicability is not ExtractorApplicability.UNRESOLVED:
            _text(self.extractor_code, "extractor_code")
            _text(self.extractor_version, "extractor_version")
            if not isinstance(self.semantic_role, ClaimSemanticRole):
                raise TypeError("resolved expectations require a semantic_role.")
        elif self.semantic_role is not None and not isinstance(
            self.semantic_role, ClaimSemanticRole
        ):
            raise TypeError("semantic_role must be a ClaimSemanticRole or None.")

    @property
    def key(self) -> tuple[int, str | None, str | None]:
        return self.source_record_id, self.extractor_code, self.extractor_version


@dataclass(frozen=True)
class ExtractorCoverageResult:
    """Selection facts for one explicit expectation, without a verdict."""

    expectation: SourceExtractorExpectation
    selection_status: SelectionCoverageStatus
    selected_extraction_id: int | None
    selected_claims: tuple[SelectedClaim, ...]
    selection_complete: bool
    significance: CoverageSignificance

    def __post_init__(self) -> None:
        if not isinstance(self.expectation, SourceExtractorExpectation):
            raise TypeError("expectation must be a SourceExtractorExpectation.")
        if not isinstance(self.selection_status, SelectionCoverageStatus):
            raise TypeError("selection_status must be a SelectionCoverageStatus.")
        if self.selected_extraction_id is not None:
            _positive(self.selected_extraction_id, "selected_extraction_id")
        claims = tuple(self.selected_claims)
        if any(not isinstance(claim, SelectedClaim) for claim in claims):
            raise TypeError("selected_claims must contain SelectedClaim values.")
        claims = tuple(sorted(claims, key=lambda c: (c.claim.source_locator, c.claim_id)))
        object.__setattr__(self, "selected_claims", claims)
        if type(self.selection_complete) is not bool:
            raise TypeError("selection_complete must be bool.")
        if not isinstance(self.significance, CoverageSignificance):
            raise TypeError("significance must be a CoverageSignificance.")
        if self.significance is not _significance_for(
            self.expectation, self.selection_status
        ):
            raise ValueError("significance must agree with expectation role and status.")
        expectation = self.expectation
        if any(
            claim.source_record_id != expectation.source_record_id
            or claim.source_record_revision_id != expectation.latest_revision_id
            or claim.extraction_id != self.selected_extraction_id
            for claim in claims
        ):
            raise ValueError("selected Claims do not match the expectation provenance.")
        if self.selection_status is SelectionCoverageStatus.SELECTED:
            if not self.selection_complete or self.selected_extraction_id is None or not claims:
                raise ValueError("selected coverage requires completed extraction and Claims.")
        elif self.selection_status is SelectionCoverageStatus.COMPLETED_EMPTY:
            if not self.selection_complete or self.selected_extraction_id is None or claims:
                raise ValueError("completed_empty coverage fields are inconsistent.")
        elif self.selection_status is SelectionCoverageStatus.INAPPLICABLE:
            if expectation.applicability is not ExtractorApplicability.INAPPLICABLE:
                raise ValueError("inapplicable status requires an inapplicable expectation.")
            if not self.selection_complete or self.selected_extraction_id is not None or claims:
                raise ValueError("inapplicable coverage fields are inconsistent.")
        else:
            if self.selection_complete or self.selected_extraction_id is not None or claims:
                raise ValueError("incomplete coverage must not contain selected results.")


@dataclass(frozen=True)
class SelectionCoverage:
    """Deterministic aggregate of all configured SourceRecord/extractor pairs."""

    vulnerability_id: int
    assessment_policy_version: str
    entries: tuple[ExtractorCoverageResult, ...]
    coverage_complete: bool
    has_current_claims: bool

    def __post_init__(self) -> None:
        _positive(self.vulnerability_id, "vulnerability_id")
        _text(self.assessment_policy_version, "assessment_policy_version")
        entries = tuple(self.entries)
        if any(not isinstance(entry, ExtractorCoverageResult) for entry in entries):
            raise TypeError("entries must contain ExtractorCoverageResult values.")
        keys = [entry.expectation.key for entry in entries]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate SourceRecord/extractor expectation key.")
        entries = tuple(sorted(entries, key=_entry_sort_key))
        object.__setattr__(self, "entries", entries)
        if type(self.coverage_complete) is not bool or type(self.has_current_claims) is not bool:
            raise TypeError("coverage_complete and has_current_claims must be bools.")
        if self.coverage_complete != _coverage_is_complete(entries):
            raise ValueError("coverage_complete must agree with entry completeness.")
        if self.has_current_claims != any(entry.selected_claims for entry in entries):
            raise ValueError("has_current_claims must agree with selected Claims.")
        if any(
            claim.vulnerability_id != self.vulnerability_id
            for entry in entries
            for claim in entry.selected_claims
        ):
            raise ValueError("selected Claims must belong to the covered Vulnerability.")

    @property
    def selected_claims(self) -> tuple[SelectedClaim, ...]:
        return tuple(claim for entry in self.entries for claim in entry.selected_claims)

    @property
    def significant_applicability_gap(self) -> bool:
        return any(
            entry.significance is CoverageSignificance.SIGNIFICANT_APPLICABILITY_GAP
            for entry in self.entries
        )

    def apply_missing_extraction_policy(self, outcome: ClaimOutcome) -> ClaimOutcome:
        """Conservatively downgrade a definitive verdict for significant gaps."""
        if not isinstance(outcome, ClaimOutcome):
            raise TypeError("outcome must be a ClaimOutcome.")
        if self.significant_applicability_gap and outcome in (
            ClaimOutcome.AFFECTED,
            ClaimOutcome.NOT_AFFECTED,
        ):
            return ClaimOutcome.UNKNOWN
        return outcome


def build_selection_coverage(
    *,
    vulnerability_id: int,
    assessment_policy_version: str,
    expectations: Sequence[SourceExtractorExpectation],
    selection_results: Sequence[ClaimSelectionResult],
) -> SelectionCoverage:
    """Join explicit expectations to exact ClaimSelectionPolicy result pairs."""
    _positive(vulnerability_id, "vulnerability_id")
    _text(assessment_policy_version, "assessment_policy_version")
    expected = tuple(expectations)
    results = tuple(selection_results)
    if any(not isinstance(item, SourceExtractorExpectation) for item in expected):
        raise TypeError("expectations must contain SourceExtractorExpectation values.")
    if any(not isinstance(item, ClaimSelectionResult) for item in results):
        raise TypeError("selection_results must contain ClaimSelectionResult values.")
    if any(result.vulnerability_id != vulnerability_id for result in results):
        raise ValueError("selection result belongs to another Vulnerability.")

    keys = [item.key for item in expected]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate SourceRecord/extractor expectation key.")
    by_pair: dict[tuple[str, str], ClaimSelectionResult] = {}
    for result in results:
        pair = (result.extractor_code, result.extractor_version)
        if pair in by_pair:
            raise ValueError("duplicate ClaimSelectionResult for extractor pair.")
        by_pair[pair] = result
    expected_pairs = {
        (item.extractor_code, item.extractor_version)
        for item in expected
        if item.applicability is ExtractorApplicability.APPLICABLE
    }
    if set(by_pair) - expected_pairs:
        raise ValueError("selection result has no applicable expectation.")

    entries: list[ExtractorCoverageResult] = []
    for expectation in expected:
        if expectation.applicability is ExtractorApplicability.INAPPLICABLE:
            entries.append(_entry(expectation, SelectionCoverageStatus.INAPPLICABLE))
            continue
        if expectation.applicability is ExtractorApplicability.UNRESOLVED:
            entries.append(_entry(expectation, SelectionCoverageStatus.INCOMPLETE))
            continue

        pair = (expectation.extractor_code, expectation.extractor_version)
        result = by_pair.get(pair)  # type: ignore[arg-type]
        if result is None:
            entries.append(_entry(expectation, SelectionCoverageStatus.INCOMPLETE))
            continue
        record = next(
            (item for item in result.source_records
             if item.source_record_id == expectation.source_record_id),
            None,
        )
        if record is None:
            raise ValueError("expected SourceRecord is absent from selection result.")
        if (record.latest_revision_id, record.latest_revision_number) != (
            expectation.latest_revision_id,
            expectation.latest_revision_number,
        ):
            raise ValueError("selection result does not match expected latest Revision.")
        if record.selection_status is SelectionStatus.MISSING_EXTRACTION:
            status = SelectionCoverageStatus.MISSING_EXTRACTION
            entries.append(_entry(expectation, status))
        elif record.selection_status is SelectionStatus.COMPLETED_EMPTY:
            entries.append(
                _entry(
                    expectation,
                    SelectionCoverageStatus.COMPLETED_EMPTY,
                    extraction_id=record.selected_extraction_id,
                )
            )
        else:
            entries.append(
                _entry(
                    expectation,
                    SelectionCoverageStatus.SELECTED,
                    extraction_id=record.selected_extraction_id,
                    claims=record.selected_claims,
                )
            )

    return SelectionCoverage(
        vulnerability_id=vulnerability_id,
        assessment_policy_version=assessment_policy_version,
        entries=tuple(entries),
        coverage_complete=_coverage_is_complete(entries),
        has_current_claims=any(item.selected_claims for item in entries),
    )


def _entry(
    expectation: SourceExtractorExpectation,
    status: SelectionCoverageStatus,
    *,
    extraction_id: int | None = None,
    claims: tuple[SelectedClaim, ...] = (),
) -> ExtractorCoverageResult:
    complete = status in (
        SelectionCoverageStatus.SELECTED,
        SelectionCoverageStatus.COMPLETED_EMPTY,
        SelectionCoverageStatus.INAPPLICABLE,
    )
    return ExtractorCoverageResult(
        expectation=expectation,
        selection_status=status,
        selected_extraction_id=extraction_id,
        selected_claims=claims,
        selection_complete=complete,
        significance=_significance_for(expectation, status),
    )


def _significance_for(
    expectation: SourceExtractorExpectation,
    status: SelectionCoverageStatus,
) -> CoverageSignificance:
    if status not in (
        SelectionCoverageStatus.MISSING_EXTRACTION,
        SelectionCoverageStatus.INCOMPLETE,
    ):
        return CoverageSignificance.NONE
    if expectation.applicability is ExtractorApplicability.UNRESOLVED:
        return CoverageSignificance.SIGNIFICANT_APPLICABILITY_GAP
    if expectation.semantic_role is ClaimSemanticRole.CONTEXTUAL_EVIDENCE:
        return CoverageSignificance.CONTEXTUAL_GAP
    if expectation.semantic_role in (
        ClaimSemanticRole.PRODUCT_VERSION_APPLICABILITY_ASSERTION,
        ClaimSemanticRole.UNSUPPORTED_APPLICABILITY_ASSERTION,
    ):
        return CoverageSignificance.SIGNIFICANT_APPLICABILITY_GAP
    return CoverageSignificance.NONE


def _entry_sort_key(entry: ExtractorCoverageResult) -> tuple[int, str, str]:
    expectation = entry.expectation
    return (
        expectation.source_record_id,
        expectation.extractor_code or "",
        expectation.extractor_version or "",
    )


def _coverage_is_complete(entries: Sequence[ExtractorCoverageResult]) -> bool:
    return bool(entries) and all(entry.selection_complete for entry in entries)


def _positive(value: object, field: str) -> None:
    if type(value) is not int or value <= 0:
        raise ValueError("{} must be a positive integer.".format(field))


def _text(value: object, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be non-empty text.".format(field))


__all__ = [
    "ClaimSemanticRole",
    "CoverageSignificance",
    "ExtractorApplicability",
    "ExtractorCoverageResult",
    "SelectionCoverage",
    "SelectionCoverageStatus",
    "SourceExtractorExpectation",
    "build_selection_coverage",
]
