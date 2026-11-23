"""Deterministic in-memory collector for tests."""

from collections.abc import Mapping
from dataclasses import dataclass

from security_agent.collectors.context import SyncContext
from security_agent.collectors.contracts import CollectorPage
from security_agent.collectors.errors import CollectorCursorError, CollectorError


@dataclass(frozen=True)
class FakeFailure:
    """Immutable description of an error to raise for a configured cursor."""

    exception_type: type[CollectorError]
    message: str

    def __post_init__(self) -> None:
        if not isinstance(self.exception_type, type) or not issubclass(
            self.exception_type, CollectorError
        ):
            raise TypeError("exception_type must be a CollectorError subclass.")
        if not isinstance(self.message, str):
            raise TypeError("message must be a string.")
        if not self.message.strip():
            raise ValueError("message must not be empty.")


class FakeCollector:
    """Serve fixed pages or failures by cursor without external I/O.

    The page objects are returned unchanged. DTOs are only shallowly frozen, so
    nested payload dictionaries remain shared and mutable.
    """

    def __init__(
        self,
        source_code: str,
        pages: Mapping[str | None, CollectorPage | FakeFailure],
    ) -> None:
        if not isinstance(source_code, str):
            raise TypeError("source_code must be a string.")
        if not source_code.strip():
            raise ValueError("source_code must not be empty.")
        if not isinstance(pages, Mapping):
            raise TypeError("pages must be a mapping of cursors to pages or failures.")

        configured_pages = dict(pages)
        for cursor, result in configured_pages.items():
            if cursor is not None and not isinstance(cursor, str):
                raise TypeError("page cursors must be strings or None.")
            if not isinstance(result, (CollectorPage, FakeFailure)):
                raise TypeError(
                    "page values must be CollectorPage or FakeFailure instances."
                )

        self.source_code = source_code
        self._pages = configured_pages
        self.calls: list[tuple[str | None, SyncContext | None]] = []

    def fetch_page(
        self,
        cursor: str | None = None,
        context: SyncContext | None = None,
    ) -> CollectorPage:
        if context is not None and not isinstance(context, SyncContext):
            raise TypeError("context must be a SyncContext or None.")
        self.calls.append((cursor, context))
        if cursor not in self._pages:
            raise CollectorCursorError("No fake collector page is configured for cursor.")

        result = self._pages[cursor]
        if isinstance(result, FakeFailure):
            raise result.exception_type(result.message)
        return result
