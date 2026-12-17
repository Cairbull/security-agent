"""Stable page error identity helpers and retry lifecycle constants."""

from datetime import datetime, timedelta

import hashlib
import json


# First qualifying failure on a page schedules its retry this long after the
# failure time. A second failure on the same page sets needs_review instead of
# moving this timestamp; the recovery path is manual (see docs/SYNC_ENGINE.md).
PAGE_ERROR_RETRY_DELAY = timedelta(minutes=15)

# Only these controlled codes count as page failures for the retry lifecycle.
# Network, rate-limit, response, cursor, database, extraction, lease,
# configuration and internal errors never create or advance a page error.
PAGE_ERROR_QUALIFYING_ERROR_CODES = frozenset(
    {
        "COLLECTOR_PARSING_ERROR",
        "INVALID_COLLECTOR_PAGE",
        "SOURCE_RECORD_INVALID",
    }
)


def is_qualifying_page_error_code(error_code: object) -> bool:
    """Return whether a controlled code counts as a page failure."""
    return isinstance(error_code, str) and error_code in PAGE_ERROR_QUALIFYING_ERROR_CODES


def page_retry_due_at(failure_time: datetime) -> datetime:
    """Return the deterministic first-retry time for one page failure."""
    if not isinstance(failure_time, datetime):
        raise TypeError("failure_time must be a datetime.")
    if failure_time.tzinfo is None or failure_time.utcoffset() is None:
        raise ValueError("failure_time must be timezone-aware.")
    return failure_time + PAGE_ERROR_RETRY_DELAY


def cursor_fingerprint(cursor: str | None) -> str:
    """Return a stable digest with a distinct representation for a null cursor."""
    if cursor is None:
        payload = b"cursor:null"
    elif isinstance(cursor, str):
        payload = b"cursor:text:" + cursor.encode("utf-8", errors="strict")
    else:
        raise TypeError("cursor must be text or None.")
    return hashlib.sha256(payload).hexdigest()


def make_page_error_key(
    session_id: str,
    phase: str,
    window_index: int,
    cursor: str | None,
) -> str:
    """Hash the logical page identity without persisting its raw cursor."""
    if not isinstance(session_id, str) or not session_id.strip():
        raise ValueError("session_id must be non-empty text.")
    if not isinstance(phase, str) or not phase.strip():
        raise ValueError("phase must be non-empty text.")
    if type(window_index) is not int or window_index < 0:
        raise ValueError("window_index must be a non-negative integer.")
    identity = json.dumps(
        [session_id, phase, window_index, cursor_fingerprint(cursor)],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8", errors="strict")
    return hashlib.sha256(identity).hexdigest()


__all__ = [
    "PAGE_ERROR_QUALIFYING_ERROR_CODES",
    "PAGE_ERROR_RETRY_DELAY",
    "cursor_fingerprint",
    "is_qualifying_page_error_code",
    "make_page_error_key",
    "page_retry_due_at",
]
