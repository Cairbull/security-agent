"""Transactional storage for immutable revisions of source records."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
from typing import Any

from sqlalchemy import insert, select
from sqlalchemy.engine import Connection

from security_agent.inventory.models import utc_timestamp
from security_agent.sources.models import SourceRecord, SourceRecordRevision, SourceRun


CANONICALIZATION_SCHEME = "json-canonical-v1"
MAX_RECORD_BYTES = 2 * 1024 * 1024


class SourceRecordValidationError(ValueError):
    """Raised when a source record is invalid or outside configured limits."""

    def __init__(self, message: str, *, category: str | None = None) -> None:
        self.category = category
        super().__init__(message)


@dataclass(frozen=True)
class SaveRevisionResult:
    source_record_id: int
    revision_id: int
    revision_number: int
    identity_created: bool
    revision_created: bool


def save_record_revision(
    connection: Connection,
    *,
    source_id: int,
    source_run_id: int,
    external_record_id: str,
    payload_json: str | bytes,
    source_published_at: str | None = None,
    source_updated_at: str | None = None,
    source_url: str | None = None,
    observed_at: str | None = None,
) -> SaveRevisionResult:
    """Save one source record in the caller's active SQLite transaction.

    The caller must serialize SQLite writers (for example with BEGIN IMMEDIATE)
    and commit this operation with the corresponding page checkpoint.
    """
    if not connection.in_transaction():
        raise SourceRecordValidationError(
            "save_record_revision requires an active transaction.",
            category="transaction_required",
        )

    external_record_id = _required_text(external_record_id, "external_record_id")
    source_published_at = _normalize_source_timestamp(source_published_at)
    source_updated_at = _normalize_source_timestamp(source_updated_at)
    source_url = _optional_text(source_url, "source_url")
    payload_text, canonical_payload = _canonicalize_payload(payload_json)
    content_hash = hashlib.sha256(canonical_payload).hexdigest()
    observed_at = _normalize_observed_at(observed_at)

    run = SourceRun.__table__
    valid_run = connection.execute(
        select(run.c.id)
        .where(run.c.id == source_run_id)
        .where(run.c.source_id == source_id)
        .where(run.c.status == "running")
    ).scalar_one_or_none()
    if valid_run is None:
        raise SourceRecordValidationError(
            "SourceRun must be running and belong to the supplied Source.",
            category="source_run_invalid",
        )

    record_table = SourceRecord.__table__
    revision_table = SourceRecordRevision.__table__
    record = connection.execute(
        select(record_table.c.id).where(
            record_table.c.source_id == source_id,
            record_table.c.external_record_id == external_record_id,
        )
    ).scalar_one_or_none()
    identity_created = record is None
    if identity_created:
        result = connection.execute(
            insert(record_table).values(
                source_id=source_id,
                external_record_id=external_record_id,
            )
        )
        record = result.inserted_primary_key[0]

    latest = connection.execute(
        select(
            revision_table.c.id,
            revision_table.c.revision_number,
            revision_table.c.content_hash,
            revision_table.c.hash_scheme,
            revision_table.c.source_published_at,
            revision_table.c.source_updated_at,
            revision_table.c.source_url,
        )
        .where(revision_table.c.source_record_id == record)
        .order_by(revision_table.c.revision_number.desc())
        .limit(1)
    ).mappings().first()

    metadata = (source_published_at, source_updated_at, source_url)
    if latest is not None and (
        latest["content_hash"],
        latest["hash_scheme"],
        latest["source_published_at"],
        latest["source_updated_at"],
        latest["source_url"],
    ) == (content_hash, CANONICALIZATION_SCHEME, *metadata):
        return SaveRevisionResult(
            source_record_id=record,
            revision_id=latest["id"],
            revision_number=latest["revision_number"],
            identity_created=identity_created,
            revision_created=False,
        )

    revision_number = 1 if latest is None else latest["revision_number"] + 1
    revision = connection.execute(
        insert(revision_table).values(
            source_record_id=record,
            source_run_id=source_run_id,
            source_id=source_id,
            revision_number=revision_number,
            content_hash=content_hash,
            hash_scheme=CANONICALIZATION_SCHEME,
            payload_json=payload_text,
            source_published_at=source_published_at,
            source_updated_at=source_updated_at,
            source_url=source_url,
            observed_at=observed_at,
        )
    )
    return SaveRevisionResult(
        source_record_id=record,
        revision_id=revision.inserted_primary_key[0],
        revision_number=revision_number,
        identity_created=identity_created,
        revision_created=True,
    )


def _canonicalize_payload(payload: str | bytes) -> tuple[str, bytes]:
    if isinstance(payload, bytes):
        raw_bytes = payload
        try:
            payload_text = payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as error:
            raise SourceRecordValidationError(
                "payload_json must be valid UTF-8.",
                category="payload_utf8_decoding_failed",
            ) from error
    elif isinstance(payload, str):
        payload_text = payload
        try:
            raw_bytes = payload.encode("utf-8", errors="strict")
        except UnicodeEncodeError as error:
            raise SourceRecordValidationError(
                "payload_json must be valid UTF-8.",
                category="payload_utf8_encoding_failed",
            ) from error
    else:
        raise SourceRecordValidationError(
            "payload_json must be str or bytes.",
            category="payload_json_type_invalid",
        )

    if len(raw_bytes) > MAX_RECORD_BYTES:
        raise SourceRecordValidationError(
            "payload_json exceeds the 2 MiB record limit.",
            category="payload_size_limit_exceeded",
        )
    if not payload_text.strip():
        raise SourceRecordValidationError(
            "payload_json must not be empty.", category="payload_empty"
        )

    try:
        value = json.loads(
            payload_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
        )
    except SourceRecordValidationError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as error:
        raise SourceRecordValidationError(
            "payload_json is not valid JSON.", category="payload_json_invalid"
        ) from error

    if not isinstance(value, dict):
        raise SourceRecordValidationError(
            "A source record payload must be a JSON object.",
            category="payload_json_not_object",
        )

    try:
        canonical = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as error:
        raise SourceRecordValidationError(
            "payload_json cannot be canonicalized.",
            category="payload_canonicalization_failed",
        ) from error
    return payload_text, canonical


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SourceRecordValidationError(
                "payload_json contains duplicate object keys.",
                category="payload_json_duplicate_keys",
            )
        result[key] = value
    return result


def _reject_non_finite_constant(value: str) -> None:
    raise SourceRecordValidationError(
        "payload_json contains a non-finite number: {}.".format(value),
        category="payload_json_non_finite_number",
    )


def _parse_finite_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise SourceRecordValidationError(
            "payload_json contains a non-finite number.",
            category="payload_json_non_finite_number",
        )
    return parsed


def _required_text(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SourceRecordValidationError(
            "{} must not be empty.".format(field_name),
            category="external_record_id_invalid",
        )
    return value


def _normalize_source_timestamp(value: str | None) -> str | None:
    """Normalize a timezone-aware ISO 8601 timestamp to UTC or return None."""
    if not isinstance(value, str) or not value.strip():
        return None
    timestamp = value.strip()
    if timestamp.endswith("Z"):
        timestamp = timestamp[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(timestamp)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        normalized = parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    return normalized.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _normalize_observed_at(value: str | None) -> str:
    if value is None:
        return utc_timestamp()
    if not isinstance(value, str) or not value.strip():
        raise SourceRecordValidationError(
            "observed_at must be null or a timezone-aware ISO 8601 timestamp.",
            category="observed_at_type_invalid",
        )
    normalized = _normalize_source_timestamp(value)
    if normalized is None:
        raise SourceRecordValidationError(
            "observed_at must be a valid timezone-aware ISO 8601 timestamp.",
            category="observed_at_timestamp_invalid",
        )
    return normalized


def _optional_text(value: str | None, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise SourceRecordValidationError(
            "{} must be null or non-empty text.".format(field_name),
            category="source_url_invalid",
        )
    return value
