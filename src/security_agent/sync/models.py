"""Data transfer objects for source synchronization."""

from dataclasses import dataclass


@dataclass(frozen=True)
class SyncResult:
    """Summary of a successfully completed source synchronization run.

    ``vulnerability_ids`` holds the unique vulnerability identifiers correlated
    during the run, ordered ascending.
    """

    source_code: str
    source_run_id: int
    status: str
    records_received: int
    records_processed: int
    records_created: int
    records_updated: int
    next_cursor: str | None
    more_pages: bool
    session_pending: bool = False
    vulnerability_ids: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.source_code, str):
            raise TypeError("source_code must be a string.")
        if not self.source_code.strip():
            raise ValueError("source_code must not be empty.")
        if type(self.source_run_id) is not int:
            raise TypeError("source_run_id must be an integer.")
        if self.source_run_id < 1:
            raise ValueError("source_run_id must be positive.")
        if not isinstance(self.status, str):
            raise TypeError("status must be a string.")
        if self.status != "succeeded":
            raise ValueError("status must be 'succeeded'.")

        counter_names = (
            "records_received",
            "records_processed",
            "records_created",
            "records_updated",
        )
        for counter_name in counter_names:
            value = getattr(self, counter_name)
            if type(value) is not int:
                raise TypeError("{} must be an integer.".format(counter_name))
            if value < 0:
                raise ValueError("{} must not be negative.".format(counter_name))

        if self.records_processed > self.records_received:
            raise ValueError("records_processed must not exceed records_received.")
        if self.records_created + self.records_updated > self.records_processed:
            raise ValueError(
                "records_created plus records_updated must not exceed "
                "records_processed."
            )

        if not isinstance(self.more_pages, bool):
            raise TypeError("more_pages must be a bool.")
        if not isinstance(self.session_pending, bool):
            raise TypeError("session_pending must be a bool.")
        if self.next_cursor is not None and not isinstance(self.next_cursor, str):
            raise TypeError("next_cursor must be a string or None.")
        if isinstance(self.next_cursor, str) and not self.next_cursor.strip():
            raise ValueError("next_cursor must not be empty.")
        if self.more_pages and self.next_cursor is None:
            raise ValueError("next_cursor is required when more_pages is true.")
        if not self.more_pages and self.next_cursor is not None:
            raise ValueError("next_cursor must be None when more_pages is false.")

        if not isinstance(self.vulnerability_ids, tuple):
            raise TypeError("vulnerability_ids must be a tuple.")
        previous_id = 0
        for vulnerability_id in self.vulnerability_ids:
            if type(vulnerability_id) is not int:
                raise TypeError("vulnerability_ids must contain integers.")
            if vulnerability_id < 1:
                raise ValueError("vulnerability_ids must be positive.")
            if vulnerability_id <= previous_id:
                raise ValueError(
                    "vulnerability_ids must be unique and strictly increasing."
                )
            previous_id = vulnerability_id
