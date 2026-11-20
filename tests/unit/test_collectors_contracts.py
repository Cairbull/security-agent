from dataclasses import FrozenInstanceError

import pytest

from security_agent.collectors.contracts import CollectorPage, RawSourceRecord
from security_agent.collectors.errors import (
    CollectorCursorError,
    CollectorError,
    CollectorNetworkError,
    CollectorParsingError,
    CollectorRateLimitError,
    CollectorResponseError,
    CollectorTimeoutError,
)


def test_raw_source_record_accepts_payload_and_optional_metadata():
    payload = {"arbitrary": [1, {"nested": True}]}
    record = RawSourceRecord("record-1", payload, source_url="https://example.invalid/1")

    assert record.external_record_id == "record-1"
    assert record.payload is payload
    assert record.source_published_at is None
    assert record.source_updated_at is None


@pytest.mark.parametrize("external_record_id", ["", " ", "\t\n"])
def test_raw_source_record_rejects_blank_external_id(external_record_id):
    with pytest.raises(ValueError, match="external_record_id"):
        RawSourceRecord(external_record_id, {})


@pytest.mark.parametrize("external_record_id", [None, 1, []])
def test_raw_source_record_rejects_non_string_external_id(external_record_id):
    with pytest.raises(TypeError, match="external_record_id"):
        RawSourceRecord(external_record_id, {})


def test_raw_source_record_accepts_valid_external_id_without_normalizing_it():
    record = RawSourceRecord("  record-1  ", {})

    assert record.external_record_id == "  record-1  "


@pytest.mark.parametrize("payload", [None, [], "{}"])
def test_raw_source_record_requires_dictionary_payload(payload):
    with pytest.raises(TypeError, match="payload"):
        RawSourceRecord("record-1", payload)


@pytest.mark.parametrize(
    "field_name",
    ["source_published_at", "source_updated_at", "source_url"],
)
@pytest.mark.parametrize("value", ["", " ", "\t"])
def test_raw_source_record_rejects_empty_optional_strings(field_name, value):
    with pytest.raises(ValueError, match=field_name):
        RawSourceRecord("record-1", {}, **{field_name: value})


@pytest.mark.parametrize(
    "field_name",
    ["source_published_at", "source_updated_at", "source_url"],
)
def test_raw_source_record_rejects_non_string_optional_values(field_name):
    with pytest.raises(TypeError, match=field_name):
        RawSourceRecord("record-1", {}, **{field_name: 1})


def test_collector_page_accepts_empty_and_non_empty_pages():
    record = RawSourceRecord("record-1", {})

    assert CollectorPage((), None, False).records == ()
    assert CollectorPage((), "cursor-2", True).records == ()
    assert CollectorPage((record,), None, False).records == (record,)


@pytest.mark.parametrize("next_cursor", [None, "", " "])
def test_collector_page_requires_cursor_when_more_pages_exist(next_cursor):
    with pytest.raises(ValueError, match="next_cursor"):
        CollectorPage((), next_cursor, True)


def test_collector_page_rejects_cursor_when_no_more_pages_exist():
    with pytest.raises(ValueError, match="next_cursor"):
        CollectorPage((), "cursor-2", False)


def test_collector_page_validates_field_types_and_records():
    with pytest.raises(TypeError, match="records"):
        CollectorPage([], None, False)
    with pytest.raises(TypeError, match="RawSourceRecord"):
        CollectorPage((object(),), None, False)
    with pytest.raises(TypeError, match="has_more"):
        CollectorPage((), None, 1)
    with pytest.raises(TypeError, match="next_cursor"):
        CollectorPage((), 1, False)


def test_raw_source_record_is_frozen():
    record = RawSourceRecord("record-1", {})

    with pytest.raises(FrozenInstanceError):
        record.external_record_id = "record-2"


def test_collector_page_is_frozen():
    page = CollectorPage((), None, False)

    with pytest.raises(FrozenInstanceError):
        page.has_more = True


def test_collector_errors_inherit_from_common_base():
    error_types = (
        CollectorNetworkError,
        CollectorTimeoutError,
        CollectorRateLimitError,
        CollectorResponseError,
        CollectorParsingError,
        CollectorCursorError,
    )

    assert all(issubclass(error_type, CollectorError) for error_type in error_types)
