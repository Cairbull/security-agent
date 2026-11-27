import json
from datetime import datetime, timezone

import httpx
import pytest

from security_agent.collectors.cisa_kev import (
    CISA_KEV_JSON_URL,
    CisaKevCollector,
)
from security_agent.collectors.context import SyncContext
from security_agent.collectors.errors import (
    CollectorNetworkError,
    CollectorParsingError,
    CollectorRateLimitError,
    CollectorResponseError,
)


def _entry(cve_id="CVE-2021-3942", **overrides):
    value = {
        "cveID": cve_id,
        "vendorProject": "Example Vendor",
        "product": "Example Product",
        "vulnerabilityName": "Example vulnerability",
        "dateAdded": "2021-01-01",
        "shortDescription": "Example description",
        "requiredAction": "Apply updates.",
        "dueDate": "2021-02-01",
        "notes": "Keep complete source record.",
        "cwes": ["CWE-79"],
    }
    value.update(overrides)
    return value


def _catalog(entries=None, **overrides):
    entries = [_entry()] if entries is None else entries
    value = {
        "catalogVersion": "2026.11.26",
        "dateReleased": "2026-11-26T00:00:00.000Z",
        "count": len(entries),
        "vulnerabilities": entries,
    }
    value.update(overrides)
    return value


def _context():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return SyncContext(
        mode="full_snapshot",
        phase="full_snapshot",
        session_id="session-1",
        window_index=0,
        window_start=None,
        window_end=None,
    )


def test_fetches_official_catalog_and_returns_complete_record_payload():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=_catalog())

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        page = CisaKevCollector(client=client).fetch_page(context=_context())

    assert requests[0].url == CISA_KEV_JSON_URL
    assert "apiKey" not in requests[0].headers
    assert page.has_more is False
    assert page.next_cursor is None
    assert len(page.records) == 1
    assert page.records[0].external_record_id == "CVE-2021-3942"
    assert page.records[0].payload == _entry()
    assert page.records[0].source_url == "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    assert page.records[0].source_published_at is None
    assert page.records[0].source_updated_at is None


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"catalogVersion": "v1", "dateReleased": "2026-01-01T00:00:00Z", "count": 0},
        _catalog(count=2),
        _catalog(entries=[_entry("invalid")]),
        _catalog(entries=[_entry(dateAdded="2026-1-1")]),
        _catalog(entries=[_entry(), _entry()]),
        _catalog(dateReleased="2026-01-01T00:00:00"),
    ],
)
def test_rejects_malformed_catalog(payload):
    with httpx.Client(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json=payload))
    ) as client:
        with pytest.raises(CollectorParsingError):
            CisaKevCollector(client=client).fetch_page(context=_context())


def test_rejects_invalid_json():
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, content=b"not json")
        )
    ) as client:
        with pytest.raises(CollectorParsingError, match="not valid JSON"):
            CisaKevCollector(client=client).fetch_page(context=_context())


def test_requires_full_snapshot_context_and_no_cursor():
    collector = CisaKevCollector(
        client=httpx.Client(
            transport=httpx.MockTransport(lambda _request: pytest.fail("unexpected request"))
        )
    )
    try:
        with pytest.raises(CollectorResponseError, match="full_snapshot"):
            collector.fetch_page()
        with pytest.raises(Exception, match="cursor"):
            collector.fetch_page("page-2", _context())
    finally:
        collector._client.close()


@pytest.mark.parametrize(
    ("status", "error_type"),
    [
        (429, CollectorRateLimitError),
        (500, CollectorNetworkError),
        (404, CollectorResponseError),
    ],
)
def test_http_statuses_are_classified_without_response_body_leaks(status, error_type):
    body = json.dumps({"message": "private-marker"})
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(status, text=body)
        )
    ) as client:
        with pytest.raises(error_type) as exc_info:
            CisaKevCollector(client=client).fetch_page(context=_context())
    assert "private-marker" not in str(exc_info.value)
