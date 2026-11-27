import json
from datetime import datetime, timezone

import httpx
import pytest

from security_agent.collectors.context import SyncContext
from security_agent.collectors.errors import (
    CollectorCursorError,
    CollectorNetworkError,
    CollectorParsingError,
    CollectorRateLimitError,
    CollectorResponseError,
    CollectorTimeoutError,
)
from security_agent.collectors.nvd import (
    DEFAULT_RESULTS_PER_PAGE,
    MAX_RESULTS_PER_PAGE,
    NvdCollector,
)
from security_agent.sync.policy import NetworkPolicy


START = datetime(2026, 1, 1, 0, 0, 0, 123000, tzinfo=timezone.utc)
END = datetime(2026, 1, 2, 0, 0, 0, 987000, tzinfo=timezone.utc)


def _context(phase="incremental", start=START, end=END):
    if phase in {"initial_history", "initial_catchup"}:
        mode = "initial"
    elif phase == "reconciliation":
        mode = "reconciliation"
    else:
        mode = "incremental"
    return SyncContext(
        mode=mode,
        phase=phase,
        session_id="test-session",
        window_index=0,
        window_start=start,
        window_end=end,
    )


def _cve(cve_id="CVE-2026-1234", **extra):
    return {
        "id": cve_id,
        "published": "2026-01-01T12:00:00.000",
        "lastModified": "2026-01-02T12:00:00.000",
        "references": [{"url": "https://example.test/advisory"}],
        "descriptions": [{"lang": "en", "value": "Fixture description"}],
        **extra,
    }


def _payload(items=(), total=None, start_index=0):
    return {
        "resultsPerPage": 2000,
        "startIndex": start_index,
        "totalResults": len(items) if total is None else total,
        "vulnerabilities": [{"cve": item} for item in items],
    }


def _collector(handler, *, policy=None, results_per_page=DEFAULT_RESULTS_PER_PAGE):
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return NvdCollector(
        network_policy=policy,
        client=client,
        results_per_page=results_per_page,
    ), client


def test_initial_history_uses_publication_dates_and_preserves_inclusive_bounds():
    seen = {}
    query_strings = []

    def handler(request):
        seen.update(dict(request.url.params))
        query_strings.append(request.url.query.decode())
        return httpx.Response(200, json=_payload([_cve()]))

    collector, client = _collector(handler)
    try:
        page = collector.fetch_page(context=_context("initial_history"))
    finally:
        client.close()

    assert seen == {
        "pubStartDate": "2026-01-01T00:00:00.123Z",
        "pubEndDate": "2026-01-02T00:00:00.987Z",
        "resultsPerPage": "2000",
        "startIndex": "0",
        "noRejected": "",
    }
    assert "noRejected" in query_strings[0].split("&")
    assert "noRejected=" not in query_strings[0]
    assert "noRejected=true" not in query_strings[0]
    assert page.records[0].external_record_id == "CVE-2026-1234"
    assert page.records[0].source_url == "https://example.test/advisory"
    assert page.records[0].source_published_at == "2026-01-01T12:00:00.000"
    assert page.records[0].source_updated_at == "2026-01-02T12:00:00.000"
    assert page.records[0].payload is not None


@pytest.mark.parametrize("phase", ["initial_catchup", "incremental", "reconciliation"])
def test_non_history_phases_use_last_modified_dates(phase):
    params_seen = {}
    query_strings = []

    def handler(request):
        params_seen.update(dict(request.url.params))
        query_strings.append(request.url.query.decode())
        return httpx.Response(200, json=_payload())

    collector, client = _collector(handler)
    try:
        collector.fetch_page(context=_context(phase))
    finally:
        client.close()
    assert params_seen["lastModStartDate"] == "2026-01-01T00:00:00.123Z"
    assert params_seen["lastModEndDate"] == "2026-01-02T00:00:00.987Z"
    assert params_seen["resultsPerPage"] == "2000"
    assert params_seen["startIndex"] == "0"
    assert "noRejected" in query_strings[0].split("&")
    assert "noRejected=" not in query_strings[0]
    assert "noRejected=true" not in query_strings[0]
    assert "pubStartDate" not in params_seen


def test_adjacent_inclusive_windows_send_shared_boundary_without_rounding():
    shared = datetime(2026, 1, 2, 0, 0, 0, 123000, tzinfo=timezone.utc)
    dates = []

    def handler(request):
        dates.append(dict(request.url.params))
        return httpx.Response(200, json=_payload())

    collector, client = _collector(handler)
    try:
        collector.fetch_page(context=_context("incremental", START, shared))
        collector.fetch_page(context=_context("incremental", shared, END))
    finally:
        client.close()
    assert dates[0]["lastModEndDate"] == dates[1]["lastModStartDate"]
    assert dates[0]["lastModEndDate"] == "2026-01-02T00:00:00.123Z"


@pytest.mark.parametrize(
    ("start", "end", "expected_start", "expected_end"),
    [
        (
            datetime(2026, 1, 1, 0, 0, 0, 123456, tzinfo=timezone.utc),
            datetime(2026, 1, 1, 0, 0, 1, 987001, tzinfo=timezone.utc),
            "2026-01-01T00:00:00.123Z",
            "2026-01-01T00:00:01.988Z",
        ),
        (
            datetime(2026, 1, 1, 0, 0, 0, 123000, tzinfo=timezone.utc),
            datetime(2026, 1, 1, 0, 0, 1, 987000, tzinfo=timezone.utc),
            "2026-01-01T00:00:00.123Z",
            "2026-01-01T00:00:01.987Z",
        ),
        (
            datetime(2026, 1, 1, 0, 0, 0, 999999, tzinfo=timezone.utc),
            datetime(2026, 1, 1, 0, 0, 1, 1, tzinfo=timezone.utc),
            "2026-01-01T00:00:00.999Z",
            "2026-01-01T00:00:01.001Z",
        ),
    ],
)
def test_submillisecond_api_bounds_expand_range_without_changing_context(
    start, end, expected_start, expected_end
):
    params_seen = {}

    def handler(request):
        params_seen.update(dict(request.url.params))
        return httpx.Response(200, json=_payload())

    context = _context("incremental", start, end)
    collector, client = _collector(handler)
    try:
        collector.fetch_page(context=context)
    finally:
        client.close()

    serialized_start = datetime.fromisoformat(
        params_seen["lastModStartDate"].replace("Z", "+00:00")
    )
    serialized_end = datetime.fromisoformat(
        params_seen["lastModEndDate"].replace("Z", "+00:00")
    )
    assert params_seen["lastModStartDate"] == expected_start
    assert params_seen["lastModEndDate"] == expected_end
    assert serialized_start <= context.window_start
    assert serialized_end >= context.window_end
    assert context.window_start == start
    assert context.window_end == end


def test_initial_cursor_is_zero_and_next_cursor_uses_received_count():
    def handler(request):
        assert request.url.params["startIndex"] == "0"
        return httpx.Response(200, json=_payload([_cve()], total=15))

    collector, client = _collector(handler)
    try:
        page = collector.fetch_page(context=_context())
    finally:
        client.close()
    assert page.has_more is True
    assert json.loads(page.next_cursor) == {"startIndex": 1, "version": 1}


@pytest.mark.parametrize(
    "cursor",
    [
        "",
        "not-json",
        '{"version":2,"startIndex":3}',
        '{"version":1,"startIndex":-1}',
        '{"version":1,"startIndex":true}',
        '{"version":1,"startIndex":0,"extra":1}',
        '{"version":1,"version":1,"startIndex":0}',
    ],
)
def test_rejects_invalid_cursor_before_http(cursor):
    collector = NvdCollector(client=httpx.Client(transport=httpx.MockTransport(
        lambda request: pytest.fail("invalid cursor must not make a request")
    )))
    try:
        with pytest.raises(CollectorCursorError):
            collector.fetch_page(cursor, _context())
    finally:
        collector._client.close()


def test_valid_cursor_sets_start_index():
    def handler(request):
        assert request.url.params["startIndex"] == "25"
        return httpx.Response(200, json=_payload(start_index=25))

    collector, client = _collector(handler)
    try:
        page = collector.fetch_page('{"version":1,"startIndex":25}', _context())
    finally:
        client.close()
    assert page.has_more is False
    assert page.next_cursor is None


def test_empty_page_before_total_results_is_a_parsing_error():
    def handler(request):
        return httpx.Response(200, json=_payload([], total=100))

    collector, client = _collector(handler)
    try:
        with pytest.raises(CollectorParsingError, match="empty page"):
            collector.fetch_page(context=_context())
    finally:
        client.close()


def test_empty_page_at_or_after_total_results_is_terminal():
    def handler(request):
        return httpx.Response(
            200,
            json={
                "resultsPerPage": 2000,
                "startIndex": 100,
                "totalResults": 100,
                "vulnerabilities": [],
            },
        )

    collector, client = _collector(handler)
    try:
        page = collector.fetch_page(
            '{"version":1,"startIndex":100}', context=_context()
        )
    finally:
        client.close()
    assert page.records == ()
    assert page.has_more is False
    assert page.next_cursor is None


def test_total_results_is_re_read_for_each_page_and_not_kept_as_baseline():
    totals = iter([10, 2])

    def handler(request):
        return httpx.Response(
            200,
            json=_payload(
                [_cve()],
                total=next(totals),
                start_index=int(request.url.params["startIndex"]),
            ),
        )

    collector, client = _collector(handler)
    try:
        first = collector.fetch_page(context=_context())
        second = collector.fetch_page(first.next_cursor, _context())
    finally:
        client.close()
    assert first.has_more is True
    assert second.has_more is False


@pytest.mark.parametrize("body", ["{", "[]", '{"totalResults":0}', '{"totalResults":-1,"vulnerabilities":[]}'])
def test_invalid_json_or_incomplete_top_level_response_is_parsing_error(body):
    collector, client = _collector(lambda request: httpx.Response(200, text=body))
    try:
        with pytest.raises(CollectorParsingError):
            collector.fetch_page(context=_context())
    finally:
        client.close()


def test_valid_cve_id_does_not_require_optional_metadata():
    cve = {"id": "CVE-2026-1234"}
    collector, client = _collector(
        lambda request: httpx.Response(200, json=_payload([cve]))
    )
    try:
        page = collector.fetch_page(context=_context())
    finally:
        client.close()

    assert len(page.records) == 1
    assert page.records[0].external_record_id == "CVE-2026-1234"
    assert page.records[0].payload == cve
    assert page.records[0].source_published_at is None
    assert page.records[0].source_updated_at is None
    assert page.records[0].source_url is None


@pytest.mark.parametrize("cve", [{"id": " "}, {"id": "not-a-cve"}, {}])
def test_invalid_or_missing_cve_metadata_is_rejected(cve):
    collector, client = _collector(lambda request: httpx.Response(200, json=_payload([cve])))
    try:
        with pytest.raises(CollectorParsingError):
            collector.fetch_page(context=_context())
    finally:
        client.close()


@pytest.mark.parametrize(
    ("status", "error_type"),
    [
        (429, CollectorRateLimitError),
        (500, CollectorNetworkError),
        (502, CollectorNetworkError),
        (503, CollectorNetworkError),
        (504, CollectorNetworkError),
        (400, CollectorResponseError),
        (401, CollectorResponseError),
        (404, CollectorResponseError),
        (501, CollectorResponseError),
        (505, CollectorResponseError),
    ],
)
def test_http_status_classification(status, error_type):
    collector, client = _collector(lambda request: httpx.Response(status, text="upstream error"))
    try:
        with pytest.raises(error_type):
            collector.fetch_page(context=_context())
    finally:
        client.close()


def test_http_response_error_includes_json_message():
    collector, client = _collector(
        lambda request: httpx.Response(
            404,
            json={"message": "The requested date range is invalid."},
        )
    )
    try:
        with pytest.raises(
            CollectorResponseError,
            match="NVD returned HTTP 404: The requested date range is invalid",
        ):
            collector.fetch_page(context=_context())
    finally:
        client.close()


def test_http_response_error_falls_back_to_text_when_json_has_no_message():
    collector, client = _collector(
        lambda request: httpx.Response(404, json={"error": "not found"})
    )
    try:
        with pytest.raises(CollectorResponseError) as exc_info:
            collector.fetch_page(context=_context())
    finally:
        client.close()

    assert '{"error":"not found"}' in str(exc_info.value)


def test_http_response_error_falls_back_to_text_when_json_is_invalid():
    collector, client = _collector(
        lambda request: httpx.Response(404, text="upstream diagnostic")
    )
    try:
        with pytest.raises(CollectorResponseError) as exc_info:
            collector.fetch_page(context=_context())
    finally:
        client.close()

    assert "upstream diagnostic" in str(exc_info.value)


def test_http_response_error_handles_empty_body():
    collector, client = _collector(lambda request: httpx.Response(404))
    try:
        with pytest.raises(CollectorResponseError) as exc_info:
            collector.fetch_page(context=_context())
    finally:
        client.close()

    assert str(exc_info.value) == "NVD returned HTTP 404."


def test_http_response_error_limits_diagnostic_length():
    collector, client = _collector(
        lambda request: httpx.Response(404, json={"message": "x" * 1000})
    )
    try:
        with pytest.raises(CollectorResponseError) as exc_info:
            collector.fetch_page(context=_context())
    finally:
        client.close()

    assert len(str(exc_info.value)) <= 530


def test_http_response_error_redacts_api_key_and_request_url_details():
    api_key = "secret-api-key-value"
    body = {
        "message": "Denied key {} for https://nvd.example.test/path?token=private&x=1".format(
            api_key
        )
    }
    client = httpx.Client(
        headers={"apiKey": api_key},
        transport=httpx.MockTransport(
            lambda request: httpx.Response(404, json=body)
        ),
    )
    collector = NvdCollector(client=client)
    try:
        with pytest.raises(CollectorResponseError) as exc_info:
            collector.fetch_page(context=_context())
    finally:
        client.close()

    diagnostic = str(exc_info.value)
    assert api_key not in diagnostic
    assert "[REDACTED]" in diagnostic
    assert "[URL REDACTED]" in diagnostic
    assert "private" not in diagnostic
    assert "nvd.example.test" not in diagnostic


@pytest.mark.parametrize(
    ("secret", "response_kwargs"),
    [
        ("json-api-key-secret", {"json": {"apiKey": "json-api-key-secret"}}),
        (
            "Bearer json-auth-secret",
            {"json": {"authorization": "Bearer json-auth-secret"}},
        ),
        ("plain-api-key-secret", {"text": "apiKey: plain-api-key-secret"}),
        (
            "Bearer plain-auth-secret",
            {"text": "authorization: Bearer plain-auth-secret"},
        ),
    ],
)
def test_http_response_error_redacts_quoted_json_and_plain_sensitive_values(
    secret, response_kwargs
):
    collector, client = _collector(
        lambda request: httpx.Response(404, **response_kwargs)
    )
    try:
        with pytest.raises(CollectorResponseError) as exc_info:
            collector.fetch_page(context=_context())
    finally:
        client.close()

    diagnostic = str(exc_info.value)
    assert secret not in diagnostic
    assert "[REDACTED]" in diagnostic


@pytest.mark.parametrize(
    ("exception", "error_type"),
    [
        (httpx.ReadTimeout("timeout"), CollectorTimeoutError),
        (httpx.ConnectError("offline"), CollectorNetworkError),
    ],
)
def test_transport_error_classification(exception, error_type):
    def handler(request):
        raise exception

    collector, client = _collector(handler)
    try:
        with pytest.raises(error_type):
            collector.fetch_page(context=_context())
    finally:
        client.close()


def test_request_timeout_comes_from_network_policy():
    timeouts = []

    def handler(request):
        timeouts.append(request.extensions["timeout"])
        return httpx.Response(200, json=_payload())

    collector, client = _collector(handler, policy=NetworkPolicy(request_timeout_seconds=17))
    try:
        collector.fetch_page(context=_context())
    finally:
        client.close()
    assert timeouts[0]["read"] == 17


def test_page_size_is_bounded_at_2000():
    assert MAX_RESULTS_PER_PAGE == 2000
    assert DEFAULT_RESULTS_PER_PAGE == 2000
    with pytest.raises(ValueError, match="2000"):
        NvdCollector(results_per_page=2001)

