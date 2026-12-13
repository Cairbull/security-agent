"""Database-backed Claim Selection Policy v1."""

from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from security_agent.assessment.selection import (
    ClaimSelectionResult,
    SelectedClaim,
    SelectionReason,
    SelectionStatus,
    SourceRecordSelectionResult,
)
from security_agent.vulnerability.affected_product_drafts import (
    AffectedProductClaimDraft,
    ClaimParserStatus,
)
from security_agent.vulnerability.models import (
    AffectedProductClaim,
    AffectedProductExtraction,
    Vulnerability,
    VulnerabilitySourceRecord,
)
from security_agent.sources.models import SourceRecordRevision


class ClaimSelectionIntegrityError(RuntimeError):
    """Stored extraction metadata does not match its Claims."""


class ClaimSelectionPolicy:
    """Select only Claims from the requested extractor on each latest Revision.

    An optional ``ecosystem`` filter scopes selection to Claims whose stored
    ``AffectedProductClaim.ecosystem`` equals the target value (for example
    ``"ubuntu:26.04"``), so Claims from other releases never enter selection
    coverage, evaluation inputs or fingerprints. When omitted, every Claim of
    the extraction is selected (legacy behavior). An optional ``product_names``
    scope additionally restricts selection to Claims whose stored product
    matches one of the case-insensitive product names; it is applied after the
    ecosystem filter and never widens it.
    """

    def select(
        self,
        connection: Connection,
        *,
        vulnerability_id: int,
        extractor_code: str,
        extractor_version: str,
        ecosystem: str | None = None,
        product_names: frozenset[str] | None = None,
    ) -> ClaimSelectionResult:
        _validate_inputs(
            connection,
            vulnerability_id,
            extractor_code,
            extractor_version,
            ecosystem=ecosystem,
            product_names=product_names,
        )
        normalized_products: frozenset[str] | None = None
        if product_names is not None:
            normalized_products = frozenset(
                name.strip().casefold() for name in product_names
            )

        if connection.execute(
            select(Vulnerability.id).where(Vulnerability.id == vulnerability_id)
        ).scalar_one_or_none() is None:
            raise ClaimSelectionIntegrityError("Vulnerability does not exist.")

        correlation = VulnerabilitySourceRecord.__table__
        revision = SourceRecordRevision.__table__
        latest_numbers = (
            select(
                correlation.c.source_record_id,
                func.max(revision.c.revision_number).label("latest_revision_number"),
            )
            .select_from(
                correlation.join(
                    revision,
                    revision.c.source_record_id == correlation.c.source_record_id,
                )
            )
            .where(correlation.c.vulnerability_id == vulnerability_id)
            .group_by(correlation.c.source_record_id)
            .subquery()
        )
        latest_rows = connection.execute(
            select(
                latest_numbers.c.source_record_id,
                revision.c.id.label("revision_id"),
                revision.c.revision_number,
            )
            .select_from(
                latest_numbers.join(
                    revision,
                    (revision.c.source_record_id == latest_numbers.c.source_record_id)
                    & (revision.c.revision_number == latest_numbers.c.latest_revision_number),
                )
            )
            .order_by(latest_numbers.c.source_record_id)
        ).mappings().all()

        records = []
        for latest in latest_rows:
            records.append(
                self._select_source_record(
                    connection,
                    vulnerability_id=vulnerability_id,
                    source_record_id=latest["source_record_id"],
                    revision_id=latest["revision_id"],
                    revision_number=latest["revision_number"],
                    extractor_code=extractor_code,
                    extractor_version=extractor_version,
                    ecosystem=ecosystem,
                    product_names=normalized_products,
                )
            )

        return ClaimSelectionResult(
            vulnerability_id=vulnerability_id,
            extractor_code=extractor_code,
            extractor_version=extractor_version,
            source_records=tuple(records),
            selection_complete=all(item.selection_complete for item in records),
            has_current_claims=any(item.has_current_claims for item in records),
        )

    @staticmethod
    def _select_source_record(
        connection: Connection,
        *,
        vulnerability_id: int,
        source_record_id: int,
        revision_id: int,
        revision_number: int,
        extractor_code: str,
        extractor_version: str,
        ecosystem: str | None,
        product_names: frozenset[str] | None,
    ) -> SourceRecordSelectionResult:
        extraction = AffectedProductExtraction.__table__
        extraction_row = connection.execute(
            select(extraction.c.id, extraction.c.claims_count)
            .where(extraction.c.source_record_id == source_record_id)
            .where(extraction.c.source_record_revision_id == revision_id)
            .where(extraction.c.extractor_code == extractor_code)
            .where(extraction.c.extractor_version == extractor_version)
            .where(extraction.c.status == "completed")
        ).mappings().one_or_none()

        if extraction_row is None:
            return SourceRecordSelectionResult(
                source_record_id=source_record_id,
                latest_revision_id=revision_id,
                latest_revision_number=revision_number,
                selected_extraction_id=None,
                selection_status=SelectionStatus.MISSING_EXTRACTION,
                selection_reason=SelectionReason.EXTRACTION_MISSING,
                selected_claims=(),
                selection_complete=False,
                has_current_claims=False,
            )

        extraction_id = extraction_row["id"]
        claims_table = AffectedProductClaim.__table__
        # The integrity check counts every stored Claim of the extraction:
        # extraction metadata describes the whole extraction, not the
        # ecosystem-filtered selection.
        all_claims_count = connection.execute(
            select(func.count())
            .select_from(claims_table)
            .where(claims_table.c.extraction_id == extraction_id)
        ).scalar_one()
        if all_claims_count != extraction_row["claims_count"]:
            raise ClaimSelectionIntegrityError(
                "AffectedProductExtraction claims_count does not match stored Claims."
            )

        claim_query = (
            select(claims_table)
            .where(claims_table.c.extraction_id == extraction_id)
            .where(claims_table.c.vulnerability_id == vulnerability_id)
        )
        if ecosystem is not None:
            # SQL equality on a nullable column excludes NULL-ecosystem Claims
            # while a filter is active; that is the intended conservative
            # behavior for release scoping.
            claim_query = claim_query.where(claims_table.c.ecosystem == ecosystem)
        claim_rows = connection.execute(
            claim_query.order_by(claims_table.c.source_locator, claims_table.c.id)
        ).mappings().all()
        selected_rows = claim_rows
        if product_names is not None:
            # Product scope is applied after the ecosystem filter and matched
            # case-insensitively; a Claim without a product name never matches.
            selected_rows = tuple(
                row
                for row in claim_rows
                if _normalize_product_name(row["product"]) in product_names
            )
        selected_claims = tuple(
            _to_selected_claim(row) for row in selected_rows
        )
        if extraction_row["claims_count"] == 0:
            status = SelectionStatus.COMPLETED_EMPTY
            reason = SelectionReason.EXTRACTION_COMPLETED_EMPTY
        elif ecosystem is not None and not claim_rows:
            # The extraction completed with Claims, but none belong to the
            # requested ecosystem (or to this Vulnerability at all). Report a
            # complete empty selection instead of an empty SELECTED result.
            status = SelectionStatus.COMPLETED_EMPTY
            reason = SelectionReason.EXTRACTION_NO_MATCHING_ECOSYSTEM_CLAIMS
        elif product_names is not None and not selected_rows:
            # The extraction completed with ecosystem-matching Claims, but
            # none belong to the requested product scope (for example,
            # packages the Inventory does not track). Report a complete empty
            # selection instead of an empty SELECTED result.
            status = SelectionStatus.COMPLETED_EMPTY
            reason = SelectionReason.EXTRACTION_NO_MATCHING_PRODUCT_CLAIMS
        else:
            status = SelectionStatus.SELECTED
            reason = SelectionReason.EXTRACTION_SELECTED

        return SourceRecordSelectionResult(
            source_record_id=source_record_id,
            latest_revision_id=revision_id,
            latest_revision_number=revision_number,
            selected_extraction_id=extraction_id,
            selection_status=status,
            selection_reason=reason,
            selected_claims=selected_claims,
            selection_complete=True,
            has_current_claims=bool(selected_claims),
        )


def _validate_inputs(
    connection: object,
    vulnerability_id: object,
    extractor_code: object,
    extractor_version: object,
    *,
    ecosystem: object = None,
    product_names: object = None,
) -> None:
    if not isinstance(connection, Connection):
        raise TypeError("connection must be a SQLAlchemy Connection.")
    if type(vulnerability_id) is not int or vulnerability_id <= 0:
        raise ValueError("vulnerability_id must be a positive integer.")
    for name, value in (
        ("extractor_code", extractor_code),
        ("extractor_version", extractor_version),
    ):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("{} must be non-empty text.".format(name))
    if ecosystem is not None and (not isinstance(ecosystem, str) or not ecosystem.strip()):
        raise ValueError("ecosystem must be non-empty text or None.")
    if product_names is not None:
        if not isinstance(product_names, (frozenset, set)):
            raise ValueError("product_names must be a frozenset of product names or None.")
        if not product_names:
            raise ValueError("product_names must not be empty when provided.")
        for value in product_names:
            if not isinstance(value, str) or not value.strip():
                raise ValueError("product_names members must be non-empty text.")


def _normalize_product_name(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().casefold()
    return normalized or None


def _to_selected_claim(row) -> SelectedClaim:
    fixed_versions = row["fixed_versions"]
    if fixed_versions is not None and (
        not isinstance(fixed_versions, list)
        or any(not isinstance(version, str) for version in fixed_versions)
    ):
        raise ClaimSelectionIntegrityError(
            "AffectedProductClaim fixed_versions is not a JSON string array."
        )
    for name in (
        "vendor",
        "product",
        "cpe_2_3",
        "ecosystem",
        "package_identifier",
        "version_scheme",
        "version_expression",
        "lower_version",
        "upper_version",
    ):
        if row[name] is not None and not isinstance(row[name], str):
            raise ClaimSelectionIntegrityError(
                "AffectedProductClaim {} is not text.".format(name)
            )
    draft = AffectedProductClaimDraft(
        vendor=row["vendor"],
        product=row["product"],
        vulnerable=row["vulnerable"],
        cpe_2_3=row["cpe_2_3"],
        ecosystem=row["ecosystem"],
        package_identifier=row["package_identifier"],
        version_scheme=row["version_scheme"],
        version_expression=row["version_expression"],
        lower_version=row["lower_version"],
        lower_inclusive=row["lower_inclusive"],
        upper_version=row["upper_version"],
        upper_inclusive=row["upper_inclusive"],
        fixed_versions=tuple(fixed_versions) if fixed_versions is not None else None,
        parser_status=ClaimParserStatus(row["parser_status"]),
        source_locator=row["source_locator"],
        configuration_context=row["configuration_context"],
    )
    return SelectedClaim(
        claim_id=row["id"],
        vulnerability_id=row["vulnerability_id"],
        source_record_id=row["source_record_id"],
        source_record_revision_id=row["source_record_revision_id"],
        extraction_id=row["extraction_id"],
        claim=draft,
    )
