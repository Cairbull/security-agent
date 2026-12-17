from datetime import datetime, timedelta, timezone

import pytest

from security_agent.sync.page_errors import (
    PAGE_ERROR_QUALIFYING_ERROR_CODES,
    PAGE_ERROR_RETRY_DELAY,
    cursor_fingerprint,
    is_qualifying_page_error_code,
    make_page_error_key,
    page_retry_due_at,
)


def test_page_error_retry_delay_is_fifteen_minutes():
    assert PAGE_ERROR_RETRY_DELAY == timedelta(minutes=15)


def test_page_retry_due_at_adds_the_deterministic_delay():
    failure = datetime(2026, 1, 10, 12, 0, tzinfo=timezone.utc)

    assert page_retry_due_at(failure) == failure + timedelta(minutes=15)
    # Repeated calls for the same failure time are identical (deterministic).
    assert page_retry_due_at(failure) == page_retry_due_at(failure)


def test_page_retry_due_at_rejects_naive_and_non_datetime_values():
    with pytest.raises(ValueError):
        page_retry_due_at(datetime(2026, 1, 10, 12, 0))
    with pytest.raises(TypeError):
        page_retry_due_at("2026-01-10T12:00:00Z")


def test_qualifying_page_error_codes_are_the_approved_set():
    assert PAGE_ERROR_QUALIFYING_ERROR_CODES == frozenset(
        {
            "COLLECTOR_PARSING_ERROR",
            "INVALID_COLLECTOR_PAGE",
            "SOURCE_RECORD_INVALID",
        }
    )


@pytest.mark.parametrize(
    "error_code",
    sorted(PAGE_ERROR_QUALIFYING_ERROR_CODES),
)
def test_qualifying_codes_are_recognised(error_code):
    assert is_qualifying_page_error_code(error_code)


@pytest.mark.parametrize(
    "error_code",
    [
        # Transient/network and other non-page-failure controlled codes.
        "COLLECTOR_NETWORK_ERROR",
        "COLLECTOR_TIMEOUT_ERROR",
        "COLLECTOR_RATE_LIMIT_ERROR",
        "COLLECTOR_RESPONSE_ERROR",
        "COLLECTOR_CURSOR_ERROR",
        "NVD_EXTRACTION_ERROR",
        "NGINX_EXTRACTION_ERROR",
        "CISA_EXTRACTION_ERROR",
        "DATABASE_ERROR",
        "CURSOR_CYCLE",
        "SOURCE_DISABLED",
        "RUN_INTERRUPTED",
        "SYNC_INTERNAL_ERROR",
        # Non-string and malformed input must never qualify.
        "",
        "full_snapshot",
        None,
        15,
        ["COLLECTOR_PARSING_ERROR"],
    ],
)
def test_non_qualifying_codes_are_rejected(error_code):
    assert is_qualifying_page_error_code(error_code) is False


def test_null_cursor_fingerprint_is_deterministic_and_distinct():
    assert cursor_fingerprint(None) == cursor_fingerprint(None)
    assert cursor_fingerprint(None) != cursor_fingerprint("")


def test_page_error_key_binds_session_phase_window_and_cursor():
    base = make_page_error_key("session", "initial_history", 0, None)

    assert len(base) == 64
    assert base != make_page_error_key("other", "initial_history", 0, None)
    assert base != make_page_error_key("session", "initial_catchup", 0, None)
    assert base != make_page_error_key("session", "initial_history", 1, None)
    assert base != make_page_error_key("session", "initial_history", 0, "cursor")


def test_page_error_key_has_a_stable_persisted_hash_vector():
    assert make_page_error_key(
        "session-42", "initial_history", 3, "cursor-α"
    ) == "53d1ddb2bbca13fce4518a9bf0cf3d656346aa90daa09c97419bca4f4410a04b"
