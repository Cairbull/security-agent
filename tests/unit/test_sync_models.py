from dataclasses import FrozenInstanceError

import pytest

from security_agent.sync import SyncResult


def _result(**overrides):
    values = {
        "source_code": "nvd",
        "source_run_id": 1,
        "status": "succeeded",
        "records_received": 3,
        "records_processed": 3,
        "records_created": 1,
        "records_updated": 1,
        "next_cursor": None,
        "more_pages": False,
    }
    values.update(overrides)
    return SyncResult(**values)


def test_sync_result_accepts_valid_values():
    result = _result(next_cursor="page-2", more_pages=True)

    assert result.source_code == "nvd"
    assert result.source_run_id == 1
    assert result.status == "succeeded"
    assert result.records_received == 3
    assert result.records_processed == 3
    assert result.records_created == 1
    assert result.records_updated == 1
    assert result.next_cursor == "page-2"
    assert result.more_pages is True


def test_sync_result_is_immutable():
    result = _result()

    with pytest.raises(FrozenInstanceError):
        result.status = "failed"


@pytest.mark.parametrize(
    "field_name",
    [
        "records_received",
        "records_processed",
        "records_created",
        "records_updated",
    ],
)
def test_sync_result_rejects_negative_counters(field_name):
    with pytest.raises(ValueError, match="must not be negative"):
        _result(**{field_name: -1})


@pytest.mark.parametrize(
    "field_name, value",
    [
        ("source_code", 1),
        ("source_run_id", True),
        ("status", None),
        ("records_received", True),
        ("records_processed", "1"),
        ("records_created", 1.0),
        ("records_updated", None),
        ("next_cursor", 2),
        ("more_pages", 1),
        ("session_pending", 1),
    ],
)
def test_sync_result_rejects_wrong_field_types(field_name, value):
    with pytest.raises(TypeError):
        _result(**{field_name: value})


@pytest.mark.parametrize("source_code", ["", " ", "\t\n"])
def test_sync_result_rejects_empty_source_code(source_code):
    with pytest.raises(ValueError, match="source_code"):
        _result(source_code=source_code)


@pytest.mark.parametrize("source_run_id", [0, -1])
def test_sync_result_requires_positive_run_id(source_run_id):
    with pytest.raises(ValueError, match="positive"):
        _result(source_run_id=source_run_id)


@pytest.mark.parametrize("status", ["running", "failed", "partial", ""])
def test_sync_result_only_allows_success_status(status):
    with pytest.raises(ValueError, match="succeeded"):
        _result(status=status)


def test_sync_result_rejects_processed_count_above_received():
    with pytest.raises(ValueError, match="records_processed"):
        _result(records_received=2, records_processed=3)


def test_sync_result_rejects_created_and_updated_above_processed():
    with pytest.raises(ValueError, match="records_created plus records_updated"):
        _result(records_processed=2, records_created=2, records_updated=1)


@pytest.mark.parametrize(
    "next_cursor, more_pages",
    [(None, True), ("page-2", False)],
)
def test_sync_result_requires_cursor_to_match_more_pages(next_cursor, more_pages):
    with pytest.raises(ValueError, match="next_cursor"):
        _result(next_cursor=next_cursor, more_pages=more_pages)


@pytest.mark.parametrize("next_cursor", ["", " ", "\t\n"])
def test_sync_result_rejects_empty_cursor(next_cursor):
    with pytest.raises(ValueError, match="next_cursor"):
        _result(next_cursor=next_cursor, more_pages=True)


def test_sync_result_accepts_empty_successful_result():
    result = _result(
        records_received=0,
        records_processed=0,
        records_created=0,
        records_updated=0,
    )

    assert result.records_received == 0
    assert result.records_processed == 0
    assert result.records_created == 0
    assert result.records_updated == 0
    assert result.next_cursor is None
    assert result.more_pages is False


def test_sync_result_accepts_empty_page_with_more_pages():
    result = _result(
        records_received=0,
        records_processed=0,
        records_created=0,
        records_updated=0,
        next_cursor="page-2",
        more_pages=True,
    )

    assert result.records_received == 0
    assert result.next_cursor == "page-2"
    assert result.more_pages is True


def test_sync_result_session_pending_is_independent_of_more_pages():
    window_complete_session_pending = _result(
        next_cursor=None, more_pages=False, session_pending=True
    )
    page_pending_legacy = _result(
        next_cursor="page-2", more_pages=True, session_pending=False
    )

    assert window_complete_session_pending.more_pages is False
    assert window_complete_session_pending.session_pending is True
    assert page_pending_legacy.more_pages is True
    assert page_pending_legacy.session_pending is False


def test_sync_result_positional_constructor_defaults_session_pending_to_false():
    result = SyncResult("nvd", 1, "succeeded", 0, 0, 0, 0, None, False)

    assert result.session_pending is False
    assert result.vulnerability_ids == ()


def test_sync_result_accepts_ascending_vulnerability_ids():
    result = _result(vulnerability_ids=(1, 4, 9))

    assert result.vulnerability_ids == (1, 4, 9)


def test_sync_result_defaults_vulnerability_ids_to_empty_tuple():
    assert _result().vulnerability_ids == ()


@pytest.mark.parametrize("vulnerability_ids", [[1], None, "1", {1}])
def test_sync_result_rejects_non_tuple_vulnerability_ids(vulnerability_ids):
    with pytest.raises(TypeError, match="vulnerability_ids"):
        _result(vulnerability_ids=vulnerability_ids)


@pytest.mark.parametrize("vulnerability_ids", [(1, "2"), (1, True), (1, 2.0)])
def test_sync_result_rejects_non_integer_vulnerability_ids(vulnerability_ids):
    with pytest.raises(TypeError, match="vulnerability_ids"):
        _result(vulnerability_ids=vulnerability_ids)


@pytest.mark.parametrize("vulnerability_ids", [(0,), (-1,), (1, 0)])
def test_sync_result_rejects_non_positive_vulnerability_ids(vulnerability_ids):
    with pytest.raises(ValueError, match="positive"):
        _result(vulnerability_ids=vulnerability_ids)


@pytest.mark.parametrize("vulnerability_ids", [(1, 1), (2, 1)])
def test_sync_result_rejects_unsorted_or_duplicate_vulnerability_ids(
    vulnerability_ids,
):
    with pytest.raises(ValueError, match="strictly increasing"):
        _result(vulnerability_ids=vulnerability_ids)
