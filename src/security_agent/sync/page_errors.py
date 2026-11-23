"""Stable page error identity helpers."""

import hashlib
import json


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


__all__ = ["cursor_fingerprint", "make_page_error_key"]
