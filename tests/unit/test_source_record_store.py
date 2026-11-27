import hashlib
import json
from datetime import datetime, timezone

import pytest

pytest.importorskip("sqlalchemy")

from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError

from security_agent.sources.models import (
    Source,
    SourceRecord,
    SourceRecordRevision,
    SourceRun,
)
from security_agent.sources.record_store import (
    CANONICALIZATION_SCHEME,
    MAX_RECORD_BYTES,
    SourceRecordValidationError,
    save_record_revision,
)


def _start_run(engine, source_code="nvd"):
    with engine.begin() as connection:
        source_id = connection.execute(
            select(Source.id).where(Source.code == source_code)
        ).scalar_one()
        result = connection.execute(
            insert(SourceRun.__table__).values(
                source_id=source_id,
                started_at="2026-01-01T00:00:00Z",
                status="running",
            )
        )
        return source_id, result.inserted_primary_key[0]


def _save(engine, source_id, run_id, **overrides):
    values = {
        "source_id": source_id,
        "source_run_id": run_id,
        "external_record_id": "record-1",
        "payload_json": '{"id":"record-1","value":1}',
        "source_published_at": "2026-01-01T00:00:00Z",
        "source_updated_at": "2026-01-01T00:00:00Z",
        "source_url": None,
        "observed_at": "2026-01-02T00:00:00Z",
    }
    values.update(overrides)
    with engine.begin() as connection:
        return save_record_revision(connection, **values)


def test_json_canonical_v1_hash_is_stable_for_key_order_and_whitespace(inventory_engine):
    source_id, run_id = _start_run(inventory_engine)
    first = _save(inventory_engine, source_id, run_id)
    second = _save(
        inventory_engine,
        source_id,
        run_id,
        payload_json=' { "value" : 1, "id" : "record-1" } ',
        observed_at="2026-01-03T00:00:00Z",
    )

    assert first.revision_created is True
    assert second.revision_created is False
    assert second.revision_number == 1
    with inventory_engine.connect() as connection:
        stored = connection.execute(
            select(SourceRecordRevision.content_hash, SourceRecordRevision.hash_scheme)
        ).one()
    canonical = json.dumps(
        {"id": "record-1", "value": 1},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    assert stored == (hashlib.sha256(canonical).hexdigest(), CANONICALIZATION_SCHEME)


def _valid_json_payload_of_size(size_bytes):
    prefix = '{"value":"'
    suffix = '"}'
    payload = prefix + "x" * (size_bytes - len(prefix.encode()) - len(suffix.encode())) + suffix
    assert len(payload.encode("utf-8")) == size_bytes
    return payload


def test_payload_at_exact_two_mib_limit_is_accepted(inventory_engine):
    source_id, run_id = _start_run(inventory_engine)
    assert MAX_RECORD_BYTES == 2 * 1024 * 1024
    payload = _valid_json_payload_of_size(MAX_RECORD_BYTES)

    result = _save(inventory_engine, source_id, run_id, payload_json=payload)

    assert result.revision_created is True


def test_payload_of_1265961_bytes_is_accepted(inventory_engine):
    source_id, run_id = _start_run(inventory_engine)
    payload = _valid_json_payload_of_size(1_265_961)

    result = _save(inventory_engine, source_id, run_id, payload_json=payload)

    assert result.revision_created is True


def test_changed_payload_and_return_to_old_payload_each_create_revision(inventory_engine):
    source_id, run_id = _start_run(inventory_engine)
    first = _save(inventory_engine, source_id, run_id)
    changed = _save(
        inventory_engine,
        source_id,
        run_id,
        payload_json='{"id":"record-1","value":2}',
    )
    reverted = _save(inventory_engine, source_id, run_id)

    assert [first.revision_number, changed.revision_number, reverted.revision_number] == [
        1,
        2,
        3,
    ]
    assert all(result.revision_created for result in (first, changed, reverted))


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_published_at", "2026-01-02T00:00:00Z"),
        ("source_updated_at", "2026-01-02T00:00:00Z"),
        ("source_url", "https://example.invalid/advisory/1"),
    ],
)
def test_each_significant_source_metadata_change_creates_revision(
    inventory_engine, field, value
):
    source_id, run_id = _start_run(inventory_engine)
    first = _save(inventory_engine, source_id, run_id)
    second = _save(inventory_engine, source_id, run_id, **{field: value})

    assert first.revision_number == 1
    assert second.revision_number == 2
    assert first.revision_id != second.revision_id


def test_source_run_and_observed_at_do_not_affect_revision_comparison(inventory_engine):
    source_id, first_run_id = _start_run(inventory_engine)
    first = _save(inventory_engine, source_id, first_run_id)
    _, second_run_id = _start_run(inventory_engine)
    second = _save(
        inventory_engine,
        source_id,
        second_run_id,
        observed_at="2026-02-01T00:00:00Z",
    )

    assert second.revision_created is False
    assert second.revision_id == first.revision_id


@pytest.mark.parametrize(
    "observed_at,expected",
    [
        (
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00.000000Z",
        ),
        (
            "2026-01-01T05:30:00+05:30",
            "2026-01-01T00:00:00.000000Z",
        ),
    ],
)
def test_observed_at_normalizes_aware_iso_timestamps(inventory_engine, observed_at, expected):
    source_id, run_id = _start_run(inventory_engine)
    result = _save(inventory_engine, source_id, run_id, observed_at=observed_at)

    with inventory_engine.connect() as connection:
        stored = connection.execute(
            select(SourceRecordRevision.observed_at).where(
                SourceRecordRevision.id == result.revision_id
            )
        ).scalar_one()
    assert stored == expected


def test_observed_at_none_uses_current_utc_time(inventory_engine):
    source_id, run_id = _start_run(inventory_engine)
    result = _save(inventory_engine, source_id, run_id, observed_at=None)

    with inventory_engine.connect() as connection:
        stored = connection.execute(
            select(SourceRecordRevision.observed_at).where(
                SourceRecordRevision.id == result.revision_id
            )
        ).scalar_one()
    parsed = datetime.fromisoformat(stored.replace("Z", "+00:00"))
    assert parsed.tzinfo is not None
    assert parsed.utcoffset() == timezone.utc.utcoffset(parsed)
    assert abs((datetime.now(timezone.utc) - parsed).total_seconds()) < 5


@pytest.mark.parametrize(
    ("observed_at", "category"),
    [
        ("2026-01-01T00:00:00", "observed_at_timestamp_invalid"),
        ("not-a-date", "observed_at_timestamp_invalid"),
        ("", "observed_at_type_invalid"),
    ],
)
def test_observed_at_rejects_naive_empty_or_invalid_values(
    inventory_engine, observed_at, category
):
    source_id, run_id = _start_run(inventory_engine)
    with pytest.raises(SourceRecordValidationError, match="observed_at") as exc_info:
        _save(inventory_engine, source_id, run_id, observed_at=observed_at)
    assert exc_info.value.category == category

    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRecord.id)).all() == []
        assert connection.execute(select(SourceRecordRevision.id)).all() == []


@pytest.mark.parametrize(
    ("payload", "category"),
    [
        ('{"id":1,"id":2}', "payload_json_duplicate_keys"),
        ('{"value":NaN}', "payload_json_non_finite_number"),
        ('{"value":Infinity}', "payload_json_non_finite_number"),
        ('{"value":-Infinity}', "payload_json_non_finite_number"),
        ("not json", "payload_json_invalid"),
        ("[]", "payload_json_not_object"),
        (b"\xff", "payload_utf8_decoding_failed"),
        ("{" + " " * MAX_RECORD_BYTES + "}", "payload_size_limit_exceeded"),
        ("", "payload_empty"),
        (123, "payload_json_type_invalid"),
        ('{"value":"\\ud800"}', "payload_canonicalization_failed"),
        ("{" + "x" * 20 + "\ud800" + "}", "payload_utf8_encoding_failed"),
    ],
)
def test_invalid_or_oversized_payload_is_rejected_before_write(
    inventory_engine, payload, category
):
    source_id, run_id = _start_run(inventory_engine)
    with inventory_engine.begin() as connection:
        with pytest.raises(SourceRecordValidationError) as exc_info:
            save_record_revision(
                connection,
                source_id=source_id,
                source_run_id=run_id,
                external_record_id="record-bad",
                payload_json=payload,
            )
    assert exc_info.value.category == category
    with inventory_engine.connect() as connection:
        assert connection.execute(select(SourceRecord.id)).all() == []
        assert connection.execute(select(SourceRecordRevision.id)).all() == []


def test_record_store_requires_active_transaction(inventory_engine):
    source_id, run_id = _start_run(inventory_engine)
    with inventory_engine.connect() as connection:
        with pytest.raises(SourceRecordValidationError, match="active transaction") as exc_info:
            save_record_revision(
                connection,
                source_id=source_id,
                source_run_id=run_id,
                external_record_id="record-1",
                payload_json="{}",
            )
    assert exc_info.value.category == "transaction_required"


def test_store_rejects_source_run_from_another_source(inventory_engine):
    nvd_source_id, nvd_run_id = _start_run(inventory_engine, "nvd")
    cisa_source_id, _ = _start_run(inventory_engine, "cisa_kev")
    with inventory_engine.begin() as connection:
        with pytest.raises(SourceRecordValidationError, match="belong") as exc_info:
            save_record_revision(
                connection,
                source_id=cisa_source_id,
                source_run_id=nvd_run_id,
                external_record_id="record-1",
                payload_json="{}",
            )
    assert exc_info.value.category == "source_run_invalid"
    assert nvd_source_id != cisa_source_id


@pytest.mark.parametrize(
    "overrides,category",
    [
        ({"external_record_id": "  "}, "external_record_id_invalid"),
        ({"source_url": "  "}, "source_url_invalid"),
    ],
)
def test_record_metadata_validation_exposes_specific_category(
    inventory_engine, overrides, category
):
    source_id, run_id = _start_run(inventory_engine)
    with pytest.raises(SourceRecordValidationError) as exc_info:
        _save(inventory_engine, source_id, run_id, **overrides)

    assert exc_info.value.category == category


def test_database_composite_foreign_key_rejects_mismatched_source(inventory_engine):
    nvd_source_id, nvd_run_id = _start_run(inventory_engine, "nvd")
    cisa_source_id, _ = _start_run(inventory_engine, "cisa_kev")
    with inventory_engine.begin() as connection:
        record_result = connection.execute(
            insert(SourceRecord.__table__).values(
                source_id=cisa_source_id,
                external_record_id="record-1",
                created_at="2026-01-01T00:00:00Z",
            )
        )
        with pytest.raises(IntegrityError):
            connection.execute(
                insert(SourceRecordRevision.__table__).values(
                    source_record_id=record_result.inserted_primary_key[0],
                    source_run_id=nvd_run_id,
                    source_id=cisa_source_id,
                    revision_number=1,
                    content_hash="0" * 64,
                    hash_scheme=CANONICALIZATION_SCHEME,
                    payload_json="{}",
                    observed_at="2026-01-01T00:00:00Z",
                )
            )


def test_record_identity_is_scoped_to_source(inventory_engine):
    nvd_source_id, nvd_run_id = _start_run(inventory_engine, "nvd")
    cisa_source_id, cisa_run_id = _start_run(inventory_engine, "cisa_kev")
    nvd = _save(inventory_engine, nvd_source_id, nvd_run_id)
    cisa = _save(inventory_engine, cisa_source_id, cisa_run_id)

    assert nvd.source_record_id != cisa.source_record_id
    assert nvd.identity_created and cisa.identity_created


@pytest.mark.parametrize(
    "field,value",
    [("source_id", "another_source"), ("external_record_id", "changed-id")],
)
def test_source_record_identity_fields_cannot_be_changed(
    inventory_engine, field, value
):
    source_id, _ = _start_run(inventory_engine, "nvd")
    other_source_id, _ = _start_run(inventory_engine, "cisa_kev")
    with inventory_engine.begin() as connection:
        result = connection.execute(
            insert(SourceRecord.__table__).values(
                source_id=source_id,
                external_record_id="stable-id",
                created_at="2026-01-01T00:00:00Z",
            )
        )
        record_id = result.inserted_primary_key[0]

    new_value = other_source_id if value == "another_source" else value
    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError, match="source record identity is immutable"):
            connection.execute(
                update(SourceRecord.__table__)
                .where(SourceRecord.id == record_id)
                .values(**{field: new_value})
            )

    with inventory_engine.connect() as connection:
        stored = connection.execute(
            select(SourceRecord.source_id, SourceRecord.external_record_id).where(
                SourceRecord.id == record_id
            )
        ).one()
    assert stored == (source_id, "stable-id")


def test_source_record_trigger_allows_non_identity_updates(inventory_engine):
    source_id, _ = _start_run(inventory_engine)
    with inventory_engine.begin() as connection:
        result = connection.execute(
            insert(SourceRecord.__table__).values(
                source_id=source_id,
                external_record_id="stable-id",
                created_at="2026-01-01T00:00:00Z",
            )
        )
        record_id = result.inserted_primary_key[0]
        connection.execute(
            update(SourceRecord.__table__)
            .where(SourceRecord.id == record_id)
            .values(created_at="2026-01-02T00:00:00Z")
        )
        connection.execute(
            update(SourceRecord.__table__)
            .where(SourceRecord.id == record_id)
            .values(source_id=source_id, external_record_id="stable-id")
        )

    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceRecord.created_at).where(SourceRecord.id == record_id)
        ).scalar_one() == "2026-01-02T00:00:00Z"


@pytest.mark.parametrize("field", ["source_published_at", "source_updated_at"])
@pytest.mark.parametrize(
    "raw_value,expected",
    [
        ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00.000000Z"),
        ("2026-01-01T05:30:00+05:30", "2026-01-01T00:00:00.000000Z"),
        ("2025-12-31T19:00:00-05:00", "2026-01-01T00:00:00.000000Z"),
        ("not-a-timestamp", None),
        ("2026-01-01T00:00:00", None),
        ("2026-01-01", None),
        (None, None),
    ],
)
def test_source_timestamps_are_normalized_or_stored_as_null(
    inventory_engine, field, raw_value, expected
):
    source_id, run_id = _start_run(inventory_engine)
    raw_json_value = json.dumps(raw_value, ensure_ascii=False)
    payload = '{{"source_timestamp":{}}}'.format(raw_json_value)
    result = _save(
        inventory_engine,
        source_id,
        run_id,
        payload_json=payload,
        **{field: raw_value},
    )

    with inventory_engine.connect() as connection:
        revision = connection.execute(
            select(
                SourceRecordRevision.source_published_at,
                SourceRecordRevision.source_updated_at,
                SourceRecordRevision.payload_json,
            ).where(SourceRecordRevision.id == result.revision_id)
        ).one()
    stored_timestamp = revision[0] if field == "source_published_at" else revision[1]
    assert stored_timestamp == expected
    assert revision[2] == payload


def test_equivalent_source_timestamps_compare_after_utc_normalization(inventory_engine):
    source_id, run_id = _start_run(inventory_engine)
    first = _save(
        inventory_engine,
        source_id,
        run_id,
        source_updated_at="2026-01-01T05:30:00+05:30",
    )
    repeated = _save(
        inventory_engine,
        source_id,
        run_id,
        source_updated_at="2026-01-01T00:00:00Z",
    )

    assert repeated.revision_created is False
    assert repeated.revision_id == first.revision_id


def test_revision_triggers_reject_update_and_delete(inventory_engine):
    source_id, run_id = _start_run(inventory_engine)
    result = _save(inventory_engine, source_id, run_id)

    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError, match="source record revisions are immutable"):
            connection.execute(
                update(SourceRecordRevision.__table__)
                .where(SourceRecordRevision.id == result.revision_id)
                .values(source_url="https://example.invalid/changed")
            )
    with inventory_engine.begin() as connection:
        with pytest.raises(IntegrityError, match="source record revisions are immutable"):
            connection.execute(
                SourceRecordRevision.__table__
                .delete()
                .where(SourceRecordRevision.id == result.revision_id)
            )


def test_caller_rollback_removes_identity_and_revision(inventory_engine):
    source_id, run_id = _start_run(inventory_engine)
    with pytest.raises(RuntimeError, match="injected failure"):
        with inventory_engine.begin() as connection:
            save_record_revision(
                connection,
                source_id=source_id,
                source_run_id=run_id,
                external_record_id="rollback-record",
                payload_json="{\"key\":\"value\"}",
            )
            raise RuntimeError("injected failure")

    with inventory_engine.connect() as connection:
        assert connection.execute(
            select(SourceRecord.id).where(
                SourceRecord.external_record_id == "rollback-record"
            )
        ).all() == []
        assert connection.execute(select(SourceRecordRevision.id)).all() == []
