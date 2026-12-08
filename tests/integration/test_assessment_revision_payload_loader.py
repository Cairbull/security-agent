from hashlib import sha256

import pytest
from sqlalchemy import insert, select

from security_agent.assessment import (
    AssessmentIntegrityError,
    SourceRecordRevisionPayloadLoader,
    assessment_read_transaction,
)
from security_agent.sources.models import Source, SourceRecord, SourceRecordRevision, SourceRun


NOW = "2026-02-03T04:05:06.123456Z"


def _create_record(connection, *, token, payloads):
    source_id = connection.execute(
        select(Source.id).where(Source.code == "nvd")
    ).scalar_one()
    run_id = connection.execute(
        insert(SourceRun.__table__)
        .values(
            source_id=source_id,
            started_at=NOW,
            finished_at=NOW,
            status="succeeded",
            records_received=len(payloads),
            records_processed=len(payloads),
            records_created=len(payloads),
            records_updated=0,
        )
        .returning(SourceRun.id)
    ).scalar_one()
    record_id = connection.execute(
        insert(SourceRecord.__table__)
        .values(
            source_id=source_id,
            external_record_id="payload-loader-{}".format(token),
            created_at=NOW,
        )
        .returning(SourceRecord.id)
    ).scalar_one()

    revisions = {}
    for revision_number, payload_json in enumerate(payloads, start=1):
        revisions[revision_number] = connection.execute(
            insert(SourceRecordRevision.__table__)
            .values(
                source_record_id=record_id,
                source_run_id=run_id,
                source_id=source_id,
                revision_number=revision_number,
                content_hash=sha256(
                    "{}:{}".format(token, revision_number).encode()
                ).hexdigest(),
                hash_scheme="json-canonical-v1",
                payload_json=payload_json,
                observed_at=NOW,
            )
            .returning(SourceRecordRevision.id)
        ).scalar_one()
    return record_id, revisions


def test_loader_returns_exact_requested_revision_when_newer_revision_exists(
    inventory_engine,
):
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            token="exact-revision",
            payloads=('{"revision":1}', '{"revision":2}'),
        )

    with inventory_engine.connect() as connection:
        payload = SourceRecordRevisionPayloadLoader().load(
            connection,
            source_record_id=record_id,
            source_record_revision_id=revisions[1],
        )
        assert payload == {"revision": 1}
        connection.rollback()


@pytest.mark.parametrize("missing_kind", ["wrong_record", "missing_revision"])
def test_loader_rejects_wrong_record_or_missing_revision(
    inventory_engine, missing_kind
):
    with inventory_engine.begin() as connection:
        first_record_id, first_revisions = _create_record(
            connection, token="first-{}".format(missing_kind), payloads=('{}',)
        )
        second_record_id, _ = _create_record(
            connection, token="second-{}".format(missing_kind), payloads=('{}',)
        )

    if missing_kind == "wrong_record":
        requested_record_id = second_record_id
        requested_revision_id = first_revisions[1]
    else:
        requested_record_id = first_record_id
        requested_revision_id = max(first_revisions.values()) + 100000

    with inventory_engine.connect() as connection:
        with pytest.raises(AssessmentIntegrityError, match="does not belong"):
            SourceRecordRevisionPayloadLoader().load(
                connection,
                source_record_id=requested_record_id,
                source_record_revision_id=requested_revision_id,
            )
        connection.rollback()


@pytest.mark.parametrize(
    ("payload_json", "message"),
    [
        ('{"broken"', "valid JSON"),
        ("[]", "JSON object"),
    ],
)
def test_loader_rejects_invalid_json_and_non_object_roots(
    inventory_engine, payload_json, message
):
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            token="invalid-{}".format(len(payload_json)),
            payloads=(payload_json,),
        )

    with inventory_engine.connect() as connection:
        with pytest.raises(AssessmentIntegrityError, match=message):
            SourceRecordRevisionPayloadLoader().load(
                connection,
                source_record_id=record_id,
                source_record_revision_id=revisions[1],
            )
        connection.rollback()


def test_loader_preserves_caller_transaction_inside_assessment_read_context(
    inventory_engine,
):
    with inventory_engine.begin() as connection:
        record_id, revisions = _create_record(
            connection,
            token="caller-transaction",
            payloads=('{"stable":true}',),
        )

    with inventory_engine.connect() as connection:
        with assessment_read_transaction(connection):
            assert connection.connection.driver_connection.in_transaction is True
            payload = SourceRecordRevisionPayloadLoader().load(
                connection,
                source_record_id=record_id,
                source_record_revision_id=revisions[1],
            )
            assert payload == {"stable": True}
            assert connection.in_transaction()
            assert connection.connection.driver_connection.in_transaction is True

        assert not connection.in_transaction()
        assert connection.connection.driver_connection.in_transaction is False
        assert connection.execute(select(SourceRecordRevision.id)).first() is not None
