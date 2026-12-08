"""Load the exact saved SourceRecordRevision payload for Assessment."""

import json

from sqlalchemy import select
from sqlalchemy.engine import Connection

from security_agent.assessment.exceptions import AssessmentIntegrityError
from security_agent.sources.models import SourceRecordRevision


class SourceRecordRevisionPayloadLoader:
    """Read a JSON object from one explicitly identified source revision."""

    def load(
        self,
        connection: Connection,
        *,
        source_record_id: int,
        source_record_revision_id: int,
    ) -> dict[str, object]:
        _validate_inputs(connection, source_record_id, source_record_revision_id)

        revision = SourceRecordRevision.__table__
        row = connection.execute(
            select(revision.c.payload_json)
            .where(revision.c.id == source_record_revision_id)
            .where(revision.c.source_record_id == source_record_id)
        ).one_or_none()
        if row is None:
            raise AssessmentIntegrityError(
                "SourceRecordRevision does not belong to the supplied SourceRecord or does not exist."
            )

        if not isinstance(row.payload_json, str):
            raise AssessmentIntegrityError(
                "Stored SourceRecordRevision payload is not text."
            )
        try:
            payload = json.loads(row.payload_json)
        except (json.JSONDecodeError, TypeError, RecursionError) as error:
            raise AssessmentIntegrityError(
                "Stored SourceRecordRevision payload is not valid JSON."
            ) from error
        if not isinstance(payload, dict):
            raise AssessmentIntegrityError(
                "Stored SourceRecordRevision payload must be a JSON object."
            )
        return payload


def _validate_inputs(
    connection: object,
    source_record_id: object,
    source_record_revision_id: object,
) -> None:
    if not isinstance(connection, Connection):
        raise TypeError("connection must be a SQLAlchemy Connection.")
    for name, value in (
        ("source_record_id", source_record_id),
        ("source_record_revision_id", source_record_revision_id),
    ):
        if type(value) is not int or value <= 0:
            raise ValueError("{} must be a positive integer.".format(name))


__all__ = ["SourceRecordRevisionPayloadLoader"]
