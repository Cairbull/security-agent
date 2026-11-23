"""Data transfer objects and protocol for source collectors."""

from dataclasses import dataclass
from typing import Any, Protocol

from security_agent.collectors.context import SyncContext


@dataclass(frozen=True)
class RawSourceRecord:
    """One source record before normalization or persistence."""

    external_record_id: str
    payload: dict[str, Any]
    source_published_at: str | None = None
    source_updated_at: str | None = None
    source_url: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.external_record_id, str):
            raise TypeError("external_record_id must be a string.")
        if not self.external_record_id.strip():
            raise ValueError("external_record_id must be a non-empty string.")
        if not isinstance(self.payload, dict):
            raise TypeError("payload must be a dictionary.")
        for field_name in ("source_published_at", "source_updated_at", "source_url"):
            value = getattr(self, field_name)
            if value is not None and not isinstance(value, str):
                raise TypeError("{} must be a string or None.".format(field_name))
            if isinstance(value, str) and not value.strip():
                raise ValueError("{} must not be empty.".format(field_name))


@dataclass(frozen=True)
class CollectorPage:
    """A page of source records and the cursor for the next request."""

    records: tuple[RawSourceRecord, ...]
    next_cursor: str | None
    has_more: bool

    def __post_init__(self) -> None:
        if not isinstance(self.records, tuple):
            raise TypeError("records must be a tuple.")
        if any(not isinstance(record, RawSourceRecord) for record in self.records):
            raise TypeError("records must contain only RawSourceRecord instances.")
        if not isinstance(self.has_more, bool):
            raise TypeError("has_more must be a bool.")
        if self.next_cursor is not None and not isinstance(self.next_cursor, str):
            raise TypeError("next_cursor must be a string or None.")
        if self.has_more:
            if self.next_cursor is None or not self.next_cursor.strip():
                raise ValueError("next_cursor must be non-empty when has_more is true.")
        elif self.next_cursor is not None:
            raise ValueError("next_cursor must be None when has_more is false.")


class Collector(Protocol):
    """Synchronous interface implemented by a source-specific collector."""

    source_code: str

    def fetch_page(
        self,
        cursor: str | None = None,
        context: SyncContext | None = None,
    ) -> CollectorPage:
        """Fetch one page; scheduled runs provide the immutable sync context."""
        ...
