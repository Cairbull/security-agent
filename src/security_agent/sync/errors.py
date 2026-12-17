"""Controlled errors raised by source synchronization."""

from dataclasses import dataclass
import json
import re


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
        "NVD_EXTRACTION_ERROR",
        "NGINX_EXTRACTION_ERROR",
        "CISA_EXTRACTION_ERROR",
        "DATABASE_ERROR",
        "CURSOR_CYCLE",
        "SOURCE_DISABLED",
        "RUN_INTERRUPTED",
        "SYNC_INTERNAL_ERROR",
    }
)

_RECORD_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
_DIAGNOSTIC_CATEGORIES = frozenset(
    {
        "transaction_required",
        "source_run_invalid",
        "payload_utf8_decoding_failed",
        "payload_utf8_encoding_failed",
        "payload_json_type_invalid",
        "payload_size_limit_exceeded",
        "payload_empty",
        "payload_json_invalid",
        "payload_json_not_object",
        "payload_canonicalization_failed",
        "payload_json_duplicate_keys",
        "payload_json_non_finite_number",
        "external_record_id_invalid",
        "observed_at_type_invalid",
        "observed_at_timestamp_invalid",
        "source_url_invalid",
        "payload_not_dict",
        "payload_json_serialization_failed",
    }
)
_DIAGNOSTIC_PHASES = frozenset(
    {"initial_history", "initial_catchup", "incremental", "reconciliation", "full_snapshot"}
)


@dataclass(frozen=True)
class RecordValidationDiagnostic:
    """Allowlisted, non-secret context for one rejected source record."""

    external_record_id: str | None
    category: str
    payload_size_bytes: int | None = None
    phase: str | None = None
    window_index: int | None = None

    def __post_init__(self) -> None:
        if self.external_record_id is not None and (
            not isinstance(self.external_record_id, str)
            or not _RECORD_ID_PATTERN.fullmatch(self.external_record_id)
        ):
            raise ValueError("external_record_id must be a CVE identifier or None.")
        if not isinstance(self.category, str) or self.category not in _DIAGNOSTIC_CATEGORIES:
            raise ValueError("category must identify an existing validation branch.")
        if self.payload_size_bytes is not None and (
            type(self.payload_size_bytes) is not int or self.payload_size_bytes < 0
        ):
            raise ValueError("payload_size_bytes must be a non-negative integer or None.")
        if self.phase is not None and self.phase not in _DIAGNOSTIC_PHASES:
            raise ValueError("phase is not a supported synchronization phase.")
        if self.window_index is not None and (
            type(self.window_index) is not int or self.window_index < 0
        ):
            raise ValueError("window_index must be a non-negative integer or None.")

    def to_json(self) -> str:
        """Serialize only the fixed diagnostic allowlist."""
        return json.dumps(
            {
                "external_record_id": self.external_record_id,
                "category": self.category,
                "payload_size_bytes": self.payload_size_bytes,
                "phase": self.phase,
                "window_index": self.window_index,
            },
            separators=(",", ":"),
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, value: str | None) -> "RecordValidationDiagnostic | None":
        """Parse a stored context while rejecting extra or malformed fields."""
        if value is None:
            return None
        try:
            decoded = json.loads(value)
        except (TypeError, ValueError, RecursionError):
            return None
        expected_fields = {
            "external_record_id",
            "category",
            "payload_size_bytes",
            "phase",
            "window_index",
        }
        if not isinstance(decoded, dict) or set(decoded) != expected_fields:
            return None
        try:
            return cls(**decoded)
        except (TypeError, ValueError):
            return None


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

    def __init__(
        self,
        source_code: str,
        source_run_id: int,
        error_code: str,
        *,
        diagnostic_context: RecordValidationDiagnostic | None = None,
    ) -> None:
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
        if diagnostic_context is not None and not isinstance(
            diagnostic_context, RecordValidationDiagnostic
        ):
            raise TypeError("diagnostic_context must be RecordValidationDiagnostic or None.")
        if diagnostic_context is not None and error_code != "SOURCE_RECORD_INVALID":
            raise ValueError(
                "diagnostic_context is only valid for SOURCE_RECORD_INVALID."
            )

        self.source_code = source_code
        self.source_run_id = source_run_id
        self.error_code = error_code
        self.diagnostic_context = diagnostic_context
        self.finalization_error: Exception | None = None
        super().__init__(
            "Synchronization failed for source {!r}, run {} ({})".format(
                source_code, source_run_id, error_code
            )
        )
