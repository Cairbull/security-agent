from dataclasses import FrozenInstanceError
from datetime import datetime, timezone

import pytest

from security_agent.collectors.context import SyncContext
from security_agent.collectors.contracts import CollectorPage, RawSourceRecord
from security_agent.collectors.errors import (
    CollectorCursorError,
    CollectorError,
    CollectorNetworkError,
)
from security_agent.collectors.fake import FakeCollector, FakeFailure


def _page(*record_ids, next_cursor=None, has_more=False):
    records = tuple(RawSourceRecord(record_id, {}) for record_id in record_ids)
    return CollectorPage(records, next_cursor, has_more)


def test_fake_collector_accepts_valid_source_and_page_mapping():
    page = _page("record-1")
    collector = FakeCollector("nvd", {None: page})

    assert collector.source_code == "nvd"
    assert collector.fetch_page(None) is page
    assert callable(collector.fetch_page)


def test_fake_collector_supports_initial_cursor_and_two_page_pagination():
    first_page = _page("record-1", next_cursor="page-2", has_more=True)
    second_page = _page("record-2")
    collector = FakeCollector("nvd", {None: first_page, "page-2": second_page})

    assert collector.fetch_page().records[0].external_record_id == "record-1"
    assert collector.fetch_page(first_page.next_cursor) is second_page


def test_fake_collector_records_cursor_context_and_call_order():
    first_page = _page("record-1", next_cursor="page-2", has_more=True)
    second_page = _page("record-2")
    collector = FakeCollector("nvd", {None: first_page, "page-2": second_page})
    context = SyncContext(
        mode="initial",
        phase="initial_history",
        session_id="session-1",
        window_index=0,
        window_start=datetime(2026, 1, 1, tzinfo=timezone.utc),
        window_end=datetime(2026, 2, 1, tzinfo=timezone.utc),
        historical_start=datetime(1999, 1, 1, tzinfo=timezone.utc),
        initial_session_started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )

    assert collector.fetch_page(None, context) is first_page
    assert collector.fetch_page("page-2", context) is second_page
    assert collector.calls == [(None, context), ("page-2", context)]


def test_fake_collector_records_context_absence_for_legacy_call():
    collector = FakeCollector("nvd", {None: _page()})

    collector.fetch_page(None)

    assert collector.calls == [(None, None)]


def test_fake_collector_returns_empty_page():
    page = _page()
    collector = FakeCollector("nvd", {None: page})

    assert collector.fetch_page(None) is page
    assert collector.fetch_page(None).records == ()


def test_fake_collector_raises_cursor_error_for_unknown_cursor():
    collector = FakeCollector("nvd", {None: _page()})

    with pytest.raises(CollectorCursorError, match="No fake collector page"):
        collector.fetch_page("unknown")


@pytest.mark.parametrize(
    "exception_type",
    [CollectorCursorError, CollectorNetworkError],
)
def test_fake_collector_raises_configured_failure(exception_type):
    failure = FakeFailure(exception_type, "configured failure")
    collector = FakeCollector("nvd", {None: failure})

    with pytest.raises(exception_type, match="configured failure"):
        collector.fetch_page(None)


def test_fake_collector_creates_a_new_exception_for_each_failed_request():
    collector = FakeCollector(
        "nvd", {None: FakeFailure(CollectorNetworkError, "temporary failure")}
    )

    raised = []
    for _ in range(2):
        with pytest.raises(CollectorNetworkError) as exc_info:
            collector.fetch_page(None)
        raised.append(exc_info.value)

    assert raised[0] is not raised[1]
    assert [str(error) for error in raised] == ["temporary failure", "temporary failure"]


def test_repeated_successful_request_returns_the_same_page():
    page = _page("record-1")
    collector = FakeCollector("nvd", {None: page})

    assert collector.fetch_page(None) is page
    assert collector.fetch_page(None) is page


def test_fake_collector_copies_the_input_mapping():
    original_page = _page("record-1")
    replacement_page = _page("record-2")
    pages = {None: original_page}
    collector = FakeCollector("nvd", pages)

    pages[None] = replacement_page
    pages["later"] = _page("record-3")

    assert collector.fetch_page(None) is original_page
    with pytest.raises(CollectorCursorError):
        collector.fetch_page("later")


@pytest.mark.parametrize("source_code", [None, 1, []])
def test_fake_collector_rejects_non_string_source_code(source_code):
    with pytest.raises(TypeError, match="source_code"):
        FakeCollector(source_code, {})


@pytest.mark.parametrize("source_code", ["", " ", "\t\n"])
def test_fake_collector_rejects_empty_source_code(source_code):
    with pytest.raises(ValueError, match="source_code"):
        FakeCollector(source_code, {})


@pytest.mark.parametrize("pages", [None, [], "not a mapping"])
def test_fake_collector_rejects_non_mapping_pages(pages):
    with pytest.raises(TypeError, match="pages"):
        FakeCollector("nvd", pages)


def test_fake_collector_rejects_invalid_cursor_and_page_values():
    with pytest.raises(TypeError, match="cursors"):
        FakeCollector("nvd", {1: _page()})
    with pytest.raises(TypeError, match="page values"):
        FakeCollector("nvd", {None: object()})


def test_fake_failure_is_frozen_and_validates_exception_type_and_message():
    failure = FakeFailure(CollectorNetworkError, "network unavailable")

    with pytest.raises(FrozenInstanceError):
        failure.message = "changed"

    with pytest.raises(TypeError, match="CollectorError subclass"):
        FakeFailure(ValueError, "wrong error family")
    with pytest.raises(TypeError, match="message"):
        FakeFailure(CollectorError, 1)
    with pytest.raises(ValueError, match="message"):
        FakeFailure(CollectorError, " ")
