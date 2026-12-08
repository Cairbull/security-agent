"""Materialize Assessment Policy rules for correlated source records."""

from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from security_agent.assessment.assessment_policy import (
    AssessmentPolicy,
    SourceExtractorRule,
)
from security_agent.assessment.selection_coverage import (
    ExtractorApplicability,
    SourceExtractorExpectation,
)
from security_agent.sources.models import Source, SourceRecord, SourceRecordRevision
from security_agent.vulnerability.models import Vulnerability, VulnerabilitySourceRecord


class AssessmentPolicyMaterializationError(RuntimeError):
    """The stored source-record evidence cannot be materialized consistently."""


class AssessmentPolicyMaterializer:
    """Build exact source/extractor expectations for one Vulnerability."""

    def materialize(
        self,
        connection: Connection,
        *,
        vulnerability_id: int,
        policy: AssessmentPolicy,
    ) -> tuple[SourceExtractorExpectation, ...]:
        _validate_inputs(connection, vulnerability_id, policy)

        vulnerability_table = Vulnerability.__table__
        if connection.execute(
            select(vulnerability_table.c.id).where(
                vulnerability_table.c.id == vulnerability_id
            )
        ).scalar_one_or_none() is None:
            raise AssessmentPolicyMaterializationError("Vulnerability does not exist.")

        source_record = SourceRecord.__table__
        source = Source.__table__
        correlation = VulnerabilitySourceRecord.__table__
        revision = SourceRecordRevision.__table__

        correlated_records = (
            select(
                correlation.c.source_record_id.label("source_record_id"),
                source.c.code.label("source_code"),
            )
            .select_from(
                correlation.join(
                    source_record,
                    source_record.c.id == correlation.c.source_record_id,
                ).join(source, source.c.id == source_record.c.source_id)
            )
            .where(correlation.c.vulnerability_id == vulnerability_id)
            .distinct()
            .subquery()
        )
        latest_numbers = (
            select(
                revision.c.source_record_id,
                func.max(revision.c.revision_number).label("latest_revision_number"),
            )
            .group_by(revision.c.source_record_id)
            .subquery()
        )
        rows = connection.execute(
            select(
                correlated_records.c.source_record_id,
                correlated_records.c.source_code,
                revision.c.id.label("latest_revision_id"),
                revision.c.revision_number.label("latest_revision_number"),
            )
            .select_from(
                correlated_records.outerjoin(
                    latest_numbers,
                    latest_numbers.c.source_record_id
                    == correlated_records.c.source_record_id,
                ).outerjoin(
                    revision,
                    (
                        revision.c.source_record_id
                        == correlated_records.c.source_record_id
                    )
                    & (
                        revision.c.revision_number
                        == latest_numbers.c.latest_revision_number
                    ),
                )
            )
            .order_by(correlated_records.c.source_record_id)
        ).mappings().all()

        rules_by_source: dict[str, list[SourceExtractorRule]] = {}
        for rule in policy.rules:
            rules_by_source.setdefault(rule.source_code, []).append(rule)

        expectations: list[SourceExtractorExpectation] = []
        for row in rows:
            source_record_id = row["source_record_id"]
            source_code = row["source_code"]
            revision_id = row["latest_revision_id"]
            revision_number = row["latest_revision_number"]
            if revision_id is None or revision_number is None:
                raise AssessmentPolicyMaterializationError(
                    "Vulnerability-linked SourceRecord has no Revision."
                )

            source_rules = rules_by_source.get(source_code, ())
            if not source_rules:
                expectations.append(
                    SourceExtractorExpectation(
                        source_record_id=source_record_id,
                        source_code=source_code,
                        latest_revision_id=revision_id,
                        latest_revision_number=revision_number,
                        applicability=ExtractorApplicability.UNRESOLVED,
                        extractor_code=None,
                        extractor_version=None,
                        semantic_role=None,
                    )
                )
                continue

            for rule in source_rules:
                expectations.append(
                    SourceExtractorExpectation(
                        source_record_id=source_record_id,
                        source_code=source_code,
                        latest_revision_id=revision_id,
                        latest_revision_number=revision_number,
                        applicability=rule.applicability,
                        extractor_code=rule.extractor_code,
                        extractor_version=rule.extractor_version,
                        semantic_role=rule.semantic_role,
                    )
                )

        return tuple(sorted(expectations, key=_expectation_sort_key))


def _validate_inputs(
    connection: object,
    vulnerability_id: object,
    policy: object,
) -> None:
    if not isinstance(connection, Connection):
        raise TypeError("connection must be a SQLAlchemy Connection.")
    if type(vulnerability_id) is not int or vulnerability_id <= 0:
        raise ValueError("vulnerability_id must be a positive integer.")
    if not isinstance(policy, AssessmentPolicy):
        raise TypeError("policy must be an AssessmentPolicy.")


def _expectation_sort_key(
    expectation: SourceExtractorExpectation,
) -> tuple[int, str, str]:
    return (
        expectation.source_record_id,
        expectation.extractor_code or "",
        expectation.extractor_version or "",
    )


__all__ = ["AssessmentPolicyMaterializationError", "AssessmentPolicyMaterializer"]
