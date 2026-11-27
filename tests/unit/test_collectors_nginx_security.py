import hashlib

import httpx
import pytest

from security_agent.collectors.context import SyncContext
from security_agent.collectors.errors import (
    CollectorCursorError,
    CollectorNetworkError,
    CollectorParsingError,
    CollectorRateLimitError,
    CollectorResponseError,
)
from security_agent.collectors.nginx_security import (
    NGINX_SECURITY_PAGE_URL,
    NGINX_SECURITY_XML_URL,
    NginxSecurityCollector,
)


def _xml(*items):
    return (
        '<!DOCTYPE article SYSTEM "../../dtd/article.dtd">'
        '<article name="nginx security advisories"><section><security>'
        + "".join(items)
        + "</security></section></article>"
    ).encode()


def _item(
    name="Example advisory",
    attrs='cve="2026-1234" good="1.31.10+, 1.30.8+" '
    'vulnerable="1.21.4-1.31.9" advisory="https://my.f5.com/advisory/1"',
    children="",
):
    return '<item name="{}" {}>{}</item>'.format(name, attrs, children)


def _context():
    return SyncContext(
        mode="full_snapshot",
        phase="full_snapshot",
        session_id="nginx-session-1",
        window_index=0,
        window_start=None,
        window_end=None,
    )


def _fetch(xml, *, status=200):
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                status,
                content=xml,
                headers={"content-type": "application/xml"},
            )
        )
    )
    try:
        return NginxSecurityCollector(client=client).fetch_page(context=_context())
    finally:
        client.close()


def test_fetches_official_xml_and_preserves_raw_advisory_and_patch_data():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, content=_xml(_item(children=(
            '<patch name="patch.2026.fix.txt" versions="1.30.8" />'
            '<patch name="patch.2026.mainline.txt" />'
        ))))

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        page = NginxSecurityCollector(client=client).fetch_page(context=_context())

    assert requests[0].url == NGINX_SECURITY_XML_URL
    assert page.has_more is False
    assert page.next_cursor is None
    record = page.records[0]
    assert record.external_record_id == "CVE-2026-1234"
    assert record.payload["attributes"]["good"] == "1.31.10+, 1.30.8+"
    assert record.payload["attributes"]["vulnerable"] == "1.21.4-1.31.9"
    assert record.payload["patches"] == [
        {"name": "patch.2026.fix.txt", "versions": "1.30.8"},
        {"name": "patch.2026.mainline.txt"},
    ]
    assert record.source_url == NGINX_SECURITY_PAGE_URL
    assert record.source_published_at is None
    assert record.source_updated_at is None


def test_catalog_with_multiple_cves_produces_independent_records():
    page = _fetch(_xml(
        _item(attrs='cve="2026-1000" good="1.30.8+" vulnerable="1.30.0-1.30.7"'),
        _item("Second", attrs='cve="2026-1001" good="1.31.2+" vulnerable="1.31.0-1.31.1"'),
    ))

    assert [record.external_record_id for record in page.records] == [
        "CVE-2026-1000",
        "CVE-2026-1001",
    ]


def test_fallback_core_id_is_stable_when_name_changes():
    first = _fetch(_xml(_item("Old title", attrs='core="CORE-2010-0121" good="0.8.33+"')))
    second = _fetch(_xml(_item("Updated title", attrs='core="CORE-2010-0121" good="0.8.33+"')))

    assert first.records[0].external_record_id == "CORE:CORE-2010-0121"
    assert second.records[0].external_record_id == first.records[0].external_record_id


def test_fallback_advisory_url_id_is_stable_when_name_changes():
    url = "https://mailman.nginx.org/pipermail/nginx-announce/example.html"
    attrs = 'advisory="{}" good="1.2.0+"'.format(url)
    first = _fetch(_xml(_item("Old title", attrs=attrs)))
    second = _fetch(_xml(_item("New title", attrs=attrs)))
    expected = "URL-SHA256:{}".format(hashlib.sha256(url.encode()).hexdigest())

    assert first.records[0].external_record_id == expected
    assert second.records[0].external_record_id == expected


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"<article>",
        b"<html><section><security><item name='x'/></security></section></html>",
        b"<article><section></section></article>",
        _xml(),
        _xml('<item cve="2026-1234" />'),
        _xml(_item(attrs='cve="not-a-cve"')),
        _xml(_item(attrs='core="CORE-1"'), _item("Renamed", attrs='core="CORE-1"')),
        _xml(_item(children="<other value=\"unexpected\" />")),
        _xml(_item(children="<patch />")),
        _xml(_item(attrs='good="1.0+" vulnerable="0.9.0-0.9.9"')),
    ],
)
def test_rejects_empty_truncated_or_structurally_invalid_catalog(payload):
    with pytest.raises(CollectorParsingError):
        _fetch(payload)


@pytest.mark.parametrize(
    ("status", "error_type"),
    [
        (429, CollectorRateLimitError),
        (500, CollectorNetworkError),
        (404, CollectorResponseError),
    ],
)
def test_http_status_errors_are_classified(status, error_type):
    with pytest.raises(error_type):
        _fetch(b"unused", status=status)


def test_requires_full_snapshot_and_rejects_cursor():
    client = httpx.Client(
        transport=httpx.MockTransport(lambda _request: pytest.fail("unexpected request"))
    )
    try:
        collector = NginxSecurityCollector(client=client)
        with pytest.raises(CollectorResponseError, match="full_snapshot"):
            collector.fetch_page()
        with pytest.raises(CollectorCursorError):
            collector.fetch_page("cursor", _context())
    finally:
        client.close()
