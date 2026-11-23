"""Controlled errors raised by source synchronization."""


# Add new controlled runtime codes here when new sources or scenarios require them.
SYNC_EXECUTION_ERROR_CODES = frozenset(
    {
        "COLLECTOR_NETWORK_ERROR",
        "COLLECTOR_TIMEOUT_ERROR",
        "COLLECTOR_RATE_LIMIT_ERROR",
        "COLLECTOR_RESPONSE_ERROR",
        "COLLECTOR_PARSING_ERROR",
        "COLLECTOR_CURSOR_ERROR",
        "INVALID_COLLECTOR_PAGE",
        "SOURCE_RECORD_INVALID",
        "DATABASE_ERROR",
        "CURSOR_CYCLE",
        "SOURCE_DISABLED",
        "RUN_INTERRUPTED",
        "SYNC_INTERNAL_ERROR",
    }
)


class SyncError(Exception):
    """Base class for synchronization errors."""


class SyncSourceDisabledError(SyncError):
    """Raised when synchronization is requested for a disabled source."""


class SyncAlreadyRunningError(SyncError):
    """Raised when another run owns an unexpired source lease."""


class SyncConfigurationError(SyncError):
    """Raised when the synchronization request or collector is misconfigured."""


class SyncLeaseLostError(SyncError):
    """Raised when this run no longer owns the source lease."""


class SyncStaleDecisionError(SyncError):
    """Raised when a scheduled action no longer applies to persisted state."""


class SyncNeedsReviewError(SyncError):
    """Raised when sync is blocked because the source needs review."""


class SyncStateConsistencyError(SyncError):
    """Raised when persisted lease state cannot be safely interpreted."""


class SyncExecutionError(SyncError):
    """A failed run with a stable identity and controlled error code."""

    def __init__(self, source_code: str, source_run_id: int, error_code: str) -> None:
        if not isinstance(source_code, str):
            raise TypeError("source_code must be a string.")
        if not source_code.strip():
            raise ValueError("source_code must not be empty.")
        if type(source_run_id) is not int:
            raise TypeError("source_run_id must be an integer.")
        if source_run_id < 1:
            raise ValueError("source_run_id must be positive.")
        if not isinstance(error_code, str):
            raise TypeError("error_code must be a string.")
        if error_code not in SYNC_EXECUTION_ERROR_CODES:
            raise ValueError("error_code must be a registered synchronization code.")

        self.source_code = source_code
        self.source_run_id = source_run_id
        self.error_code = error_code
        self.finalization_error: Exception | None = None
        super().__init__(
            "Synchronization failed for source {!r}, run {} ({})".format(
                source_code, source_run_id, error_code
            )
        )
