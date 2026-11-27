import json

import pytest

from security_agent.sync import (
    SyncAlreadyRunningError,
    SyncConfigurationError,
    SyncError,
    SyncExecutionError,
    SyncLeaseLostError,
    SyncNeedsReviewError,
    SyncResult,
    SyncSourceDisabledError,
    SyncStaleDecisionError,
    SyncStateConsistencyError,
)
from security_agent.sync.errors import SYNC_EXECUTION_ERROR_CODES
from security_agent.sync.errors import RecordValidationDiagnostic


SYNC_ERROR_TYPES = (
    SyncSourceDisabledError,
    SyncAlreadyRunningError,
    SyncConfigurationError,
    SyncLeaseLostError,
    SyncNeedsReviewError,
    SyncExecutionError,
    SyncStaleDecisionError,
    SyncStateConsistencyError,
)


def test_all_sync_errors_inherit_from_common_base():
    assert all(issubclass(error_type, SyncError) for error_type in SYNC_ERROR_TYPES)


@pytest.mark.parametrize(
    "error_type",
    [
        SyncError,
        SyncSourceDisabledError,
        SyncAlreadyRunningError,
        SyncConfigurationError,
        SyncLeaseLostError,
        SyncStateConsistencyError,
    ],
)
def test_simple_sync_errors_can_be_created_without_arguments(error_type):
    error = error_type()

    assert isinstance(error, SyncError)
    assert str(error) == ""


def test_sync_execution_error_exposes_run_identity_and_controlled_code():
    error = SyncExecutionError("nvd", 7, "COLLECTOR_TIMEOUT_ERROR")

    assert error.source_code == "nvd"
    assert error.source_run_id == 7
    assert error.error_code == "COLLECTOR_TIMEOUT_ERROR"
    assert str(error) == "Synchronization failed for source 'nvd', run 7 (COLLECTOR_TIMEOUT_ERROR)"


def test_sync_execution_error_string_does_not_depend_on_arbitrary_exception_text():
    error = SyncExecutionError("nvd", 7, "DATABASE_ERROR")

    assert "DATABASE_ERROR" in str(error)
    assert "password" not in str(error)


def test_record_validation_diagnostic_round_trips_only_allowlisted_fields():
    diagnostic = RecordValidationDiagnostic(
        external_record_id="CVE-2026-1234",
        category="payload_size_limit_exceeded",
        payload_size_bytes=1_048_577,
        phase="initial_history",
        window_index=4,
    )

    serialized = diagnostic.to_json()
    assert RecordValidationDiagnostic.from_json(serialized) == diagnostic
    assert set(json.loads(serialized)) == {
        "external_record_id",
        "category",
        "payload_size_bytes",
        "phase",
        "window_index",
    }
    assert RecordValidationDiagnostic.from_json(
        serialized[:-1] + ',"payload":"secret"}'
    ) is None


def test_sync_execution_error_carries_diagnostic_without_changing_error_code():
    diagnostic = RecordValidationDiagnostic(
        external_record_id="CVE-2026-1234",
        category="payload_json_invalid",
        phase="initial_history",
        window_index=0,
    )
    error = SyncExecutionError(
        "nvd", 135, "SOURCE_RECORD_INVALID", diagnostic_context=diagnostic
    )

    assert error.error_code == "SOURCE_RECORD_INVALID"
    assert error.diagnostic_context == diagnostic
    assert "secret" not in str(error)


def test_record_validation_diagnostic_rejects_nonexistent_validation_category():
    with pytest.raises(ValueError, match="existing validation branch"):
        RecordValidationDiagnostic(
            external_record_id="CVE-2026-1234",
            category="hypothetical_validation_failure",
        )


@pytest.mark.parametrize("error_code", sorted(SYNC_EXECUTION_ERROR_CODES))
def test_sync_execution_error_accepts_registered_codes(error_code):
    error = SyncExecutionError("nvd", 1, error_code)

    assert error.error_code == error_code


@pytest.mark.parametrize("error_code", ["", "connection refused", "UNKNOWN_CODE"])
def test_sync_execution_error_rejects_unregistered_or_uncontrolled_code(error_code):
    with pytest.raises(ValueError, match="registered synchronization code"):
        SyncExecutionError("nvd", 1, error_code)


@pytest.mark.parametrize(
    "source_code, source_run_id, error_code",
    [
        ("", 1, "DATABASE_ERROR"),
        ("nvd", True, "DATABASE_ERROR"),
        ("nvd", 0, "DATABASE_ERROR"),
        ("nvd", 1, None),
    ],
)
def test_sync_execution_error_validates_constructor_arguments(
    source_code, source_run_id, error_code
):
    with pytest.raises((TypeError, ValueError)):
        SyncExecutionError(source_code, source_run_id, error_code)


def test_public_package_exports_contracts_and_errors():
    from security_agent import sync

    assert sync.SyncResult is SyncResult
    assert sync.SyncError is SyncError
    assert sync.SyncSourceDisabledError is SyncSourceDisabledError
    assert sync.SyncAlreadyRunningError is SyncAlreadyRunningError
    assert sync.SyncConfigurationError is SyncConfigurationError
    assert sync.SyncLeaseLostError is SyncLeaseLostError
    assert sync.SyncNeedsReviewError is SyncNeedsReviewError
    assert sync.SyncExecutionError is SyncExecutionError
    assert sync.SyncStateConsistencyError is SyncStateConsistencyError
    assert sync.SyncStaleDecisionError is SyncStaleDecisionError
    assert set(sync.__all__) == {
        "SyncResult",
        "SyncError",
        "SyncSourceDisabledError",
        "SyncAlreadyRunningError",
        "SyncConfigurationError",
        "SyncLeaseLostError",
        "SyncNeedsReviewError",
        "SyncExecutionError",
        "SyncStateConsistencyError",
        "SyncStaleDecisionError",
        "SourceSyncOutcome",
        "run_scheduled_sync",
    }
    assert "SourceNotFoundError" not in sync.__all__
