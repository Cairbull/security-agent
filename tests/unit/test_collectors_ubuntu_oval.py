"""Offline unit tests for the Ubuntu OVAL CVE feed collector."""

import bz2
import json
from datetime import datetime, timezone

import httpx
import pytest

from security_agent.collectors import ubuntu_oval
from security_agent.collectors.context import SyncContext
from security_agent.collectors.errors import (
    CollectorCursorError,
    CollectorNetworkError,
    CollectorParsingError,
    CollectorRateLimitError,
    CollectorResponseError,
    CollectorTimeoutError,
)
from security_agent.collectors.ubuntu_oval import (
    UBUNTU_OVAL_FEED_URL,
    UbuntuOvalCollector,
)
from security_agent.sync.policy import NetworkPolicy


_NS_DECL = 'xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"'
_LINUX_NS_DECL = (
    'xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"'
)

_INVENTORY_ID = "oval:com.ubuntu.resolute:def:100"
_PKG_TEST_ID = "oval:com.ubuntu.resolute:t:dpkg:1"
_UNAME_TEST_ID = "oval:com.ubuntu.resolute:t:uname:1"
_OBJ_ID = "oval:com.ubuntu.resolute:o:dpkg:1"
_STATE_ID = "oval:com.ubuntu.resolute:s:dpkg:1"
_VAR_ID = "oval:com.ubuntu.resolute:v:names:1"
_DEFAULT_COMMENT = (
    "example source package in resolute, might be affected and may need fixing."
)

_SUFFIX = 2025000100000000


def _context(session_id="ubuntu-oval-session-1"):
    return SyncContext(
        mode="full_snapshot",
        phase="full_snapshot",
        session_id=session_id,
        window_index=0,
        window_start=None,
        window_end=None,
    )


def _incremental_context():
    return SyncContext(
        mode="incremental",
        phase="incremental",
        session_id="ubuntu-oval-incremental",
        window_index=0,
        window_start=datetime(2026, 1, 1, tzinfo=timezone.utc),
        window_end=datetime(2026, 2, 1, tzinfo=timezone.utc),
    )


# -- fixture builders -------------------------------------------------------


def _inventory_definition(definition_id=_INVENTORY_ID):
    return '<definition id="{}" version="100" class="inventory"/>'.format(
        definition_id
    )


def _vuln_definition(
    suffix,
    criterion_refs,
    *,
    comments=None,
    definition_class="vulnerability",
    definition_id=None,
    extend_ref=_INVENTORY_ID,
    applicability="true",
    emit_extend=True,
    emit_title=True,
    emit_platform=True,
    emit_description=True,
    emit_references=True,
    emit_advisory=True,
    top_operator=None,
    description_text=None,
):
    if definition_id is None:
        definition_id = "oval:com.ubuntu.resolute:def:{}".format(suffix)
    title = "CVE-2025-{} on Ubuntu 26.04 LTS (resolute)".format(suffix)
    if description_text is None:
        description_text = "Description for definition {}.".format(suffix)

    parts = [
        '<definition id="{}" version="1" class="{}">'.format(
            definition_id, definition_class
        )
    ]
    metadata = ["<metadata>"]
    if emit_title:
        metadata.append("<title>{}</title>".format(title))
    if emit_platform:
        metadata.append(
            "<affected><platform>Ubuntu 26.04 LTS (resolute)</platform></affected>"
        )
    if emit_references:
        metadata.append(
            '<reference source="USN" ref_id="USN-{}" '
            'ref_url="https://ubuntu.com/security/notices/USN-{}"/>'.format(
                suffix, suffix
            )
        )
    if emit_description:
        metadata.append("<description>{}</description>".format(description_text))
    if emit_advisory:
        metadata.append(
            '<advisory from="security@ubuntu.com">'
            "<severity>medium</severity>"
            "<rights>Copyright Ubuntu</rights>"
            "<public_date>2025-06-15T10:30:00Z</public_date>"
            "<bug>https://launchpad.net/bugs/{}</bug>".format(suffix)
            + "<bug>https://launchpad.net/bugs/related-{}</bug>".format(suffix)
            + '<cve href="https://people.canonical.com/~ubuntu-security/cve/'
            'CVE-2025-{}" priority="medium" public="20250615"'
            ' usns="USN-{}" cvss3_score="5.5">CVE-2025-{}</cve>'.format(
                suffix, suffix, suffix
            )
            + "</advisory>"
        )
    metadata.append("</metadata>")
    parts.extend(metadata)
    criteria_attrs = ' operator="{}"'.format(top_operator) if top_operator else ""
    parts.append("<criteria{}>".format(criteria_attrs))
    if emit_extend:
        parts.append(
            '<extend_definition definition_ref="{}" applicability_check="{}"/>'.format(
                extend_ref, applicability
            )
        )
    for index, ref in enumerate(criterion_refs):
        comment = comments[index] if comments is not None else _DEFAULT_COMMENT
        if comment is None:
            parts.append('<criterion test_ref="{}"/>'.format(ref))
        else:
            parts.append(
                '<criterion test_ref="{}" comment="{}"/>'.format(ref, comment)
            )
    parts.append("</criteria>")
    parts.append("</definition>")
    return "".join(parts)


def _dpkg_test(
    test_id,
    object_ref=_OBJ_ID,
    state_ref=_STATE_ID,
    check="at least one",
    existence="at_least_one_exists",
    extra_child="",
):
    xml = (
        '<linux:dpkginfo_test id="{}" version="1" check="{}" '
        'check_existence="{}">'.format(test_id, check, existence)
    )
    if object_ref is not None:
        xml += '<linux:object object_ref="{}"/>'.format(object_ref)
    if state_ref is not None:
        xml += '<linux:state state_ref="{}"/>'.format(state_ref)
    xml += extra_child + "</linux:dpkginfo_test>"
    return xml


def _uname_test(test_id=_UNAME_TEST_ID):
    return (
        '<linux:uname_test id="{}" version="1" check="at least one" '
        'check_existence="at_least_one_exists">'
        '<linux:object object_ref="oval:com.ubuntu.resolute:o:uname:1"/>'
        "</linux:uname_test>".format(test_id)
    )


def _variable_test(test_id, comment):
    return (
        '<variable_test id="{}" version="1" check="all" '
        'check_existence="all_exist" comment="{}"/>'.format(test_id, comment)
    )


def _family_test(test_id):
    return (
        '<family_test id="{}" version="1" check="at least one" '
        'check_existence="at_least_one_exists"/>'.format(test_id)
    )


def _dpkg_object(
    obj_id=_OBJ_ID,
    var_ref=_VAR_ID,
    var_check="at least one",
    literal_name=False,
):
    if literal_name:
        name = "<linux:name>literal-package</linux:name>"
    else:
        name = '<linux:name var_ref="{}" var_check="{}"/>'.format(var_ref, var_check)
    return (
        '<linux:dpkginfo_object id="{}" version="1">{}</linux:dpkginfo_object>'.format(
            obj_id, name
        )
    )


def _dpkg_state(
    state_id=_STATE_ID,
    version="1:2.39-0ubuntu8.2",
    operation="less than",
    datatype="debian_evr_string",
    evr_var_ref=None,
    emit_evr=True,
):
    if not emit_evr:
        return '<linux:dpkginfo_state id="{}" version="1"/>'.format(state_id)
    attrs = 'datatype="{}" operation="{}"'.format(datatype, operation)
    if evr_var_ref is not None:
        attrs += ' var_ref="{}"'.format(evr_var_ref)
    return (
        '<linux:dpkginfo_state id="{}" version="1">'
        '<linux:evr {}>{}</linux:evr></linux:dpkginfo_state>'.format(
            state_id, attrs, version
        )
    )


def _const_variable(var_id=_VAR_ID, names=("curl", "wget"), datatype="string"):
    values = "".join("<value>{}</value>".format(name) for name in names)
    return (
        '<constant_variable id="{}" version="1" datatype="{}">'
        "{}</constant_variable>".format(var_id, datatype, values)
    )


def _document(
    defs=(),
    tests=(),
    objects=(),
    states=(),
    variables=(),
    generator="<generator/>",
    omit=(),
    root_extra="",
):
    sections = []
    if "definitions" not in omit:
        sections.append("<definitions>{}</definitions>".format("".join(defs)))
    if "tests" not in omit:
        sections.append("<tests>{}</tests>".format("".join(tests)))
    if "objects" not in omit:
        sections.append("<objects>{}</objects>".format("".join(objects)))
    if "states" not in omit:
        sections.append("<states>{}</states>".format("".join(states)))
    if "variables" not in omit:
        sections.append("<variables>{}</variables>".format("".join(variables)))
    return (
        "<oval_definitions {} {}>{}{}{}</oval_definitions>".format(
            _NS_DECL, _LINUX_NS_DECL, generator, "".join(sections), root_extra
        )
    )


def _valid_document(**overrides):
    """One package-carrying vulnerability definition with a standard pool."""
    kwargs = dict(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    kwargs.update(overrides)
    return _document(**kwargs)


def _cve_element():
    return (
        '<cve href="https://people.canonical.com/~ubuntu-security/cve/'
        'CVE-2025-{}" priority="medium" public="20250615"'
        ' usns="USN-{}" cvss3_score="5.5">CVE-2025-{}</cve>'.format(
            _SUFFIX, _SUFFIX, _SUFFIX
        )
    )


def _bz2(xml_text):
    return bz2.compress(xml_text.encode())


def _collector(content, *, status=200, headers=None, handler=None):
    def default_handler(request):
        return httpx.Response(status, content=content, headers=headers)

    return httpx.Client(transport=httpx.MockTransport(handler or default_handler))


def _fetch(
    xml_text, *, cursor=None, session_id="ubuntu-oval-session-1", **client_kwargs
):
    client = _collector(_bz2(xml_text), **client_kwargs)
    try:
        return UbuntuOvalCollector(client=client).fetch_page(
            cursor, _context(session_id)
        )
    finally:
        client.close()


def _mutate(document, old, new):
    assert old in document, "fixture mutation target not found"
    return document.replace(old, new, 1)


# -- happy path and payload schema -------------------------------------------


def test_source_code_and_feed_url_are_fixed():
    assert UbuntuOvalCollector.source_code == "ubuntu_oval_cve_resolute"
    assert UBUNTU_OVAL_FEED_URL == (
        "https://security-metadata.canonical.com/oval/"
        "com.ubuntu.resolute.cve.oval.xml.bz2"
    )
    assert ubuntu_oval.UBUNTU_OVAL_PAGE_SIZE == 1000


def test_fetches_official_feed_and_emits_exact_payload_schema():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, content=_bz2(_valid_document()))

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        page = UbuntuOvalCollector(client=client).fetch_page(context=_context())

    assert requests[0].url == UBUNTU_OVAL_FEED_URL
    assert page.has_more is False
    assert page.next_cursor is None
    assert len(page.records) == 1

    record = page.records[0]
    assert record.external_record_id == (
        "oval:com.ubuntu.resolute:def:{}".format(_SUFFIX)
    )
    assert record.source_url == UBUNTU_OVAL_FEED_URL
    assert record.source_published_at == "2025-06-15T10:30:00Z"
    assert record.source_updated_at is None

    payload = record.payload
    assert list(payload) == [
        "definition_id",
        "version",
        "title",
        "platform",
        "references",
        "description",
        "advisory",
        "packages",
    ]
    assert payload["definition_id"] == record.external_record_id
    assert payload["version"] == "1"
    assert payload["title"].startswith("CVE-2025-")
    assert payload["platform"] == "Ubuntu 26.04 LTS (resolute)"
    assert payload["references"] == [
        {
            "source": "USN",
            "ref_id": "USN-{}".format(_SUFFIX),
            "ref_url": "https://ubuntu.com/security/notices/USN-{}".format(_SUFFIX),
        }
    ]
    assert payload["description"] == "Description for definition {}.".format(_SUFFIX)

    advisory = payload["advisory"]
    assert list(advisory) == [
        "from",
        "severity",
        "rights",
        "public_date",
        "bug",
        "cve",
    ]
    assert advisory["from"] == "security@ubuntu.com"
    assert advisory["severity"] == "medium"
    assert advisory["rights"] == "Copyright Ubuntu"
    assert advisory["public_date"] == "2025-06-15T10:30:00Z"
    assert advisory["bug"] == [
        "https://launchpad.net/bugs/{}".format(_SUFFIX),
        "https://launchpad.net/bugs/related-{}".format(_SUFFIX),
    ]
    # cve attributes are stored raw; usns/cvss_* and the cve text are ignored.
    assert advisory["cve"] == {
        "href": (
            "https://people.canonical.com/~ubuntu-security/cve/"
            "CVE-2025-{}".format(_SUFFIX)
        ),
        "priority": "medium",
        "public": "20250615",
    }

    assert payload["packages"] == [
        {
            "name": "curl",
            "fixed_version": "1:2.39-0ubuntu8.2",
            "operation": "less than",
            "comment": _DEFAULT_COMMENT,
        },
        {
            "name": "wget",
            "fixed_version": "1:2.39-0ubuntu8.2",
            "operation": "less than",
            "comment": _DEFAULT_COMMENT,
        },
    ]


def test_description_is_stored_raw_and_may_be_empty():
    document = _valid_document(
        defs=[
            _inventory_definition(),
            _vuln_definition(
                2025000100000001,
                [_PKG_TEST_ID],
                description_text="Line one.\n  Line two with spaces.",
            ),
            _vuln_definition(2025000100000002, [_PKG_TEST_ID], description_text=""),
        ]
    )
    page = _fetch(document)

    first, second = page.records
    assert first.payload["description"] == "Line one.\n  Line two with spaces."
    assert second.payload["description"] == ""


def test_criterion_without_comment_is_allowed():
    document = _valid_document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID], comments=[None]),
        ]
    )
    page = _fetch(document)
    assert page.records[0].payload["packages"][0]["comment"] is None


# -- kernel exclusion ---------------------------------------------------------


def test_kernel_only_definitions_are_excluded_and_mixed_keep_packages():
    document = _document(
        defs=[
            _inventory_definition(),
            # Pure-kernel definition: excluded entirely.
            _vuln_definition(2025000100000001, [_UNAME_TEST_ID]),
            # Mixed definition: only the package criterion is emitted.
            _vuln_definition(
                2025000100000002,
                [_PKG_TEST_ID, _UNAME_TEST_ID],
                comments=["package criterion", "kernel criterion"],
            ),
            # Package-only definition.
            _vuln_definition(2025000100000003, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID), _uname_test()],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    page = _fetch(document)

    emitted_ids = [record.external_record_id for record in page.records]
    assert emitted_ids == [
        "oval:com.ubuntu.resolute:def:2025000100000002",
        "oval:com.ubuntu.resolute:def:2025000100000003",
    ]
    mixed = page.records[0]
    assert all(pkg["name"] in ("curl", "wget") for pkg in mixed.payload["packages"])
    assert all(
        pkg["comment"] == "package criterion"
        for pkg in mixed.payload["packages"]
    )


def test_variable_test_without_kernel_marker_is_rejected():
    base_defs = lambda suffix: [  # noqa: E731 - terse fixture helper
        _inventory_definition(),
        _vuln_definition(
            suffix, ["oval:com.ubuntu.resolute:t:var:1"], comments=[None]
        ),
    ]
    shared = dict(
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )

    ambiguous = _document(
        defs=base_defs(_SUFFIX),
        tests=[_variable_test("oval:com.ubuntu.resolute:t:var:1", "some packages")],
        **shared
    )
    with pytest.raises(CollectorParsingError, match="kernel marker"):
        _fetch(ambiguous)

    missing_comment = _document(
        defs=base_defs(_SUFFIX),
        tests=[
            '<variable_test id="oval:com.ubuntu.resolute:t:var:1" version="1" '
            'check="all" check_existence="all_exist"/>'
        ],
        **shared
    )
    with pytest.raises(CollectorParsingError, match="kernel marker"):
        _fetch(missing_comment)


def test_variable_test_kernel_marker_is_case_insensitive():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(
                _SUFFIX, ["oval:com.ubuntu.resolute:t:var:1"], comments=[None]
            ),
        ],
        tests=[
            _variable_test("oval:com.ubuntu.resolute:t:var:1", "All Kernel images")
        ],
        objects=[],
        states=[],
        variables=[],
    )
    # The only criterion is kernel-classified, so no package records remain.
    with pytest.raises(CollectorParsingError, match="package criteria"):
        _fetch(document)


def test_variable_test_with_unsupported_check_attributes_is_rejected():
    document = _document(
        defs=[_inventory_definition()],
        tests=[
            '<variable_test id="oval:com.ubuntu.resolute:t:var:1" version="1" '
            'check="at least one" check_existence="all_exist" comment="kernel"/>'
        ],
        objects=[],
        states=[],
        variables=[],
    )
    with pytest.raises(CollectorParsingError, match="unsupported check attributes"):
        _fetch(document)


def test_unknown_test_kind_is_tolerated_when_unreferenced_but_rejected_when_referenced():
    tolerated = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[
            _dpkg_test(_PKG_TEST_ID),
            _family_test("oval:com.ubuntu.resolute:t:fam:1"),
        ],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    assert len(_fetch(tolerated).records) == 1

    referenced = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(
                _SUFFIX, ["oval:com.ubuntu.resolute:t:fam:1"], comments=[None]
            ),
        ],
        tests=[_family_test("oval:com.ubuntu.resolute:t:fam:1")],
        objects=[],
        states=[],
        variables=[],
    )
    with pytest.raises(CollectorParsingError, match="unsupported test kind"):
        _fetch(referenced)


# -- deduplication ------------------------------------------------------------


def test_repeated_test_ref_within_one_definition_is_deduplicated():
    document = _valid_document(
        defs=[
            _inventory_definition(),
            _vuln_definition(
                _SUFFIX,
                [_PKG_TEST_ID, _PKG_TEST_ID],
                comments=["first comment", "second comment"],
            ),
        ]
    )
    page = _fetch(document)
    packages = page.records[0].payload["packages"]
    assert [pkg["name"] for pkg in packages] == ["curl", "wget"]
    assert all(pkg["comment"] == "first comment" for pkg in packages)


def test_same_package_shared_by_two_tests_is_deduplicated():
    second_test_id = "oval:com.ubuntu.resolute:t:dpkg:2"
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(
                _SUFFIX, [_PKG_TEST_ID, second_test_id], comments=[None, None]
            ),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID), _dpkg_test(second_test_id)],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    page = _fetch(document)
    packages = page.records[0].payload["packages"]
    assert [(pkg["name"], pkg["fixed_version"]) for pkg in packages] == [
        ("curl", "1:2.39-0ubuntu8.2"),
        ("wget", "1:2.39-0ubuntu8.2"),
    ]


def test_same_name_with_different_versions_is_kept():
    second_test_id = "oval:com.ubuntu.resolute:t:dpkg:2"
    second_state_id = "oval:com.ubuntu.resolute:s:dpkg:2"
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(
                _SUFFIX, [_PKG_TEST_ID, second_test_id], comments=[None, None]
            ),
        ],
        tests=[
            _dpkg_test(_PKG_TEST_ID),
            _dpkg_test(second_test_id, state_ref=second_state_id),
        ],
        objects=[_dpkg_object()],
        states=[_dpkg_state(), _dpkg_state(second_state_id, version="1:2.40-0ubuntu1")],
        variables=[_const_variable()],
    )
    page = _fetch(document)
    packages = page.records[0].payload["packages"]
    assert [(pkg["name"], pkg["fixed_version"]) for pkg in packages] == [
        ("curl", "1:2.39-0ubuntu8.2"),
        ("wget", "1:2.39-0ubuntu8.2"),
        ("curl", "1:2.40-0ubuntu1"),
        ("wget", "1:2.40-0ubuntu1"),
    ]


# -- ordering, pagination, determinism ----------------------------------------


def test_records_are_ordered_by_numeric_suffix_regardless_of_document_order():
    document = _valid_document(
        defs=[
            _inventory_definition(),
            _vuln_definition(2025000300000000, [_PKG_TEST_ID]),
            _vuln_definition(2025000100000000, [_PKG_TEST_ID]),
            _vuln_definition(2025000200000000, [_PKG_TEST_ID]),
        ]
    )
    page = _fetch(document)
    assert [record.external_record_id for record in page.records] == [
        "oval:com.ubuntu.resolute:def:2025000100000000",
        "oval:com.ubuntu.resolute:def:2025000200000000",
        "oval:com.ubuntu.resolute:def:2025000300000000",
    ]


def test_pagination_walk_is_deterministic_complete_and_matches_single_page(
    monkeypatch,
):
    monkeypatch.setattr(ubuntu_oval, "UBUNTU_OVAL_PAGE_SIZE", 2)
    suffixes = [
        2025000100000000,
        2025000200000000,
        2025000300000000,
        2025000400000000,
        2025000500000000,
    ]
    document = _valid_document(
        defs=[_inventory_definition()]
        + [
            _vuln_definition(suffix, [_PKG_TEST_ID])
            for suffix in sorted(suffixes, reverse=True)
        ]
    )
    expected_ids = [
        "oval:com.ubuntu.resolute:def:{}".format(suffix) for suffix in suffixes
    ]

    def walk():
        client = _collector(_bz2(document))
        try:
            collector = UbuntuOvalCollector(client=client)
            cursor = None
            walked = []
            pages = 0
            while True:
                page = collector.fetch_page(cursor, _context())
                pages += 1
                assert len(page.records) <= 2
                walked.extend(record.external_record_id for record in page.records)
                if not page.has_more:
                    assert page.next_cursor is None
                    break
                cursor = page.next_cursor
            return walked, pages
        finally:
            client.close()

    walked_first, pages = walk()
    walked_second, _ = walk()
    assert walked_first == walked_second
    assert walked_first == expected_ids
    assert pages == 3

    # With the real page size, one fetch returns every record in the same order.
    monkeypatch.undo()
    single = _fetch(document)
    assert [record.external_record_id for record in single.records] == expected_ids


def test_cursor_beyond_last_record_returns_empty_page():
    page = _fetch(
        _valid_document(), cursor='{"lastSuffix":9999999999999999,"version":1}'
    )
    assert page.records == ()
    assert page.has_more is False
    assert page.next_cursor is None


def test_small_watermark_serves_from_the_beginning():
    # Real-feed suffixes are huge, so any small watermark replays from the start.
    full = _fetch(_valid_document())
    resumed = _fetch(_valid_document(), cursor='{"lastSuffix":5000,"version":1}')
    assert [record.external_record_id for record in resumed.records] == [
        record.external_record_id for record in full.records
    ]


# -- session cache -------------------------------------------------------------


def test_session_cache_avoids_refetch_and_new_session_redownloads():
    request_count = 0

    def handler(request):
        nonlocal request_count
        request_count += 1
        return httpx.Response(200, content=_bz2(_valid_document()))

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        collector = UbuntuOvalCollector(client=client)

        first = collector.fetch_page(None, _context("session-A"))
        assert request_count == 1

        cached = collector.fetch_page(None, _context("session-A"))
        assert request_count == 1
        assert cached.records == first.records

        other_session = collector.fetch_page(None, _context("session-B"))
        assert request_count == 2
        assert other_session.records == first.records

        # The cache is single-slot: switching sessions evicts, so returning
        # to session A re-downloads instead of serving stale entries.
        back_to_a = collector.fetch_page(None, _context("session-A"))
        assert request_count == 3
        assert back_to_a.records == first.records


# -- volatile fields -----------------------------------------------------------


def test_generator_timestamp_and_http_headers_never_reach_records():
    marker = "GENERATOR-VOLATILE-TIMESTAMP-2026-12-13T09-00-00Z"

    def serialized(generator):
        document = _valid_document(generator=generator)
        page = _fetch(document)
        return json.dumps(
            [
                {
                    "id": record.external_record_id,
                    "published": record.source_published_at,
                    "updated": record.source_updated_at,
                    "url": record.source_url,
                    "payload": record.payload,
                }
                for record in page.records
            ],
            separators=(",", ":"),
        )

    first = serialized("<generator><timestamp>{}</timestamp></generator>".format(marker))
    second = serialized(
        "<generator><timestamp>2020-01-01T00:00:00Z</timestamp></generator>"
    )
    assert first == second
    assert marker not in first
    assert "2020-01-01" not in first
    assert "etag" not in first.lower()
    assert "last-modified" not in first.lower()
    assert "fetched_at" not in first
    assert "retrieved_at" not in first


def test_response_headers_do_not_change_payloads():
    plain = _fetch(_valid_document())
    headed = _fetch(
        _valid_document(),
        headers={
            "ETag": '"volatile-etag"',
            "Last-Modified": "Sun, 13 Dec 2026 09:00:00 GMT",
        },
    )
    assert json.dumps(plain.records[0].payload) == json.dumps(
        headed.records[0].payload
    )


# -- cursor validation ----------------------------------------------------------


@pytest.mark.parametrize(
    "cursor",
    [
        "",
        "   ",
        "not-json",
        "{}",
        '{"version":1}',
        '{"lastSuffix":5}',
        '{"version":2,"lastSuffix":5}',
        '{"version":"1","lastSuffix":5}',
        '{"version":1,"lastSuffix":0}',
        '{"version":1,"lastSuffix":-3}',
        '{"version":1,"lastSuffix":"5"}',
        '{"version":1,"lastSuffix":true}',
        '{"version":1,"lastSuffix":5,"extra":1}',
        '{"version":1,"version":1,"lastSuffix":5}',
        "[1,2]",
        "5",
        "null",
    ],
)
def test_invalid_cursors_are_rejected(cursor):
    with pytest.raises(CollectorCursorError):
        _fetch(_valid_document(), cursor=cursor)


def test_valid_cursor_round_trips_and_encodes_canonically():
    # A single record fits in one page, so no continuation cursor is issued.
    assert _fetch(_valid_document()).next_cursor is None

    cursor = ubuntu_oval._encode_cursor(2025000100000000)
    assert cursor == '{"lastSuffix":2025000100000000,"version":1}'

    # Resuming at the last served suffix leaves nothing behind it.
    resumed = _fetch(_valid_document(), cursor=cursor)
    assert resumed.records == ()
    assert resumed.has_more is False


def test_context_is_checked_before_cursor_and_no_request_is_made():
    def handler(request):
        pytest.fail("unexpected HTTP request")

    client = _collector(b"", handler=handler)
    try:
        collector = UbuntuOvalCollector(client=client)
        with pytest.raises(CollectorResponseError, match="full_snapshot"):
            collector.fetch_page("garbage-cursor", None)
        with pytest.raises(CollectorResponseError, match="full_snapshot"):
            collector.fetch_page(None, None)
        with pytest.raises(CollectorResponseError, match="full_snapshot"):
            collector.fetch_page("garbage-cursor", _incremental_context())
        with pytest.raises(CollectorResponseError, match="full_snapshot"):
            collector.fetch_page(None, _incremental_context())
    finally:
        client.close()


# -- HTTP status and transport errors -------------------------------------------


@pytest.mark.parametrize(
    ("status", "error_type"),
    [
        (429, CollectorRateLimitError),
        (500, CollectorNetworkError),
        (502, CollectorNetworkError),
        (503, CollectorNetworkError),
        (504, CollectorNetworkError),
        (403, CollectorResponseError),
        (404, CollectorResponseError),
        (301, CollectorResponseError),
    ],
)
def test_http_status_errors_are_classified(status, error_type):
    client = _collector(b"unused body", status=status)
    try:
        with pytest.raises(error_type):
            UbuntuOvalCollector(client=client).fetch_page(context=_context())
    finally:
        client.close()


@pytest.mark.parametrize(
    ("exception", "error_type"),
    [
        (httpx.ReadTimeout("slow"), CollectorTimeoutError),
        (httpx.ConnectTimeout("slow"), CollectorTimeoutError),
        (httpx.ConnectError("offline"), CollectorNetworkError),
        (httpx.ReadError("broken"), CollectorNetworkError),
        (httpx.RequestError("generic"), CollectorNetworkError),
    ],
)
def test_transport_error_classification(exception, error_type):
    def handler(request):
        raise exception

    client = _collector(b"", handler=handler)
    try:
        with pytest.raises(error_type):
            UbuntuOvalCollector(client=client).fetch_page(context=_context())
    finally:
        client.close()


def test_request_timeout_comes_from_network_policy():
    timeouts = []

    def handler(request):
        timeouts.append(request.extensions["timeout"])
        return httpx.Response(200, content=_bz2(_valid_document()))

    policy = NetworkPolicy(request_timeout_seconds=17)
    client = _collector(b"", handler=handler)
    try:
        UbuntuOvalCollector(network_policy=policy, client=client).fetch_page(
            context=_context()
        )
    finally:
        client.close()
    assert timeouts[0]["read"] == 17


# -- byte-level failures ---------------------------------------------------------


def test_truncated_bzip2_stream_fails():
    client = _collector(_bz2(_valid_document())[:-1])
    try:
        with pytest.raises(CollectorParsingError, match="truncated bzip2"):
            UbuntuOvalCollector(client=client).fetch_page(context=_context())
    finally:
        client.close()


def test_empty_body_fails_as_truncated_stream():
    client = _collector(b"")
    try:
        with pytest.raises(CollectorParsingError, match="truncated bzip2"):
            UbuntuOvalCollector(client=client).fetch_page(context=_context())
    finally:
        client.close()


def test_corrupt_bzip2_data_fails():
    client = _collector(b"this is definitely not a bzip2 stream")
    try:
        with pytest.raises(CollectorParsingError, match="not a valid bzip2 stream"):
            UbuntuOvalCollector(client=client).fetch_page(context=_context())
    finally:
        client.close()


def test_compressed_size_cap_is_enforced(monkeypatch):
    monkeypatch.setattr(ubuntu_oval, "MAX_UBUNTU_OVAL_COMPRESSED_BYTES", 8)
    with pytest.raises(CollectorParsingError, match="compressed size cap"):
        _fetch(_valid_document())


def test_decompressed_size_cap_is_enforced(monkeypatch):
    monkeypatch.setattr(ubuntu_oval, "MAX_UBUNTU_OVAL_DECOMPRESSED_BYTES", 16)
    with pytest.raises(CollectorParsingError, match="decompressed size cap"):
        _fetch(_valid_document())


def test_caps_are_generous_for_the_real_feed():
    assert ubuntu_oval.MAX_UBUNTU_OVAL_COMPRESSED_BYTES >= 32 * 1024 * 1024
    assert ubuntu_oval.MAX_UBUNTU_OVAL_DECOMPRESSED_BYTES >= 256 * 1024 * 1024


def test_malformed_xml_mid_stream_fails():
    broken = (
        "<oval_definitions {} {}><definitions></definitionX></oval_definitions>".format(
            _NS_DECL, _LINUX_NS_DECL
        )
    ).encode()
    client = _collector(bz2.compress(broken))
    try:
        with pytest.raises(CollectorParsingError, match="complete, valid XML"):
            UbuntuOvalCollector(client=client).fetch_page(context=_context())
    finally:
        client.close()


def test_incomplete_xml_at_final_drain_fails():
    # Well-formed prefix that never closes: the failure surfaces at close().
    incomplete = "<oval_definitions {} {}><definitions/>".format(
        _NS_DECL, _LINUX_NS_DECL
    ).encode()
    client = _collector(bz2.compress(incomplete))
    try:
        with pytest.raises(CollectorParsingError, match="complete, valid XML"):
            UbuntuOvalCollector(client=client).fetch_page(context=_context())
    finally:
        client.close()


def test_junk_after_root_element_fails():
    junky = _valid_document().encode() + b"<trailing/>"
    client = _collector(bz2.compress(junky))
    try:
        with pytest.raises(CollectorParsingError, match="complete, valid XML"):
            UbuntuOvalCollector(client=client).fetch_page(context=_context())
    finally:
        client.close()


def test_wrong_root_element_fails():
    client = _collector(bz2.compress(b"<html><body>not oval</body></html>"))
    try:
        with pytest.raises(CollectorParsingError, match="unexpected root element"):
            UbuntuOvalCollector(client=client).fetch_page(context=_context())
    finally:
        client.close()


# -- structural failures ---------------------------------------------------------


@pytest.mark.parametrize(
    ("omitted", "match"),
    [
        ("definitions", "exactly one definitions section"),
        ("tests", "exactly one tests section"),
        ("objects", "exactly one objects section"),
        ("states", "exactly one states section"),
        ("variables", "exactly one variables section"),
    ],
)
def test_missing_root_sections_fail(omitted, match):
    with pytest.raises(CollectorParsingError, match=match):
        _fetch(_valid_document(omit=(omitted,)))


def test_duplicate_root_section_fails():
    document = _mutate(_valid_document(), "<tests>", "<tests/><tests>")
    with pytest.raises(CollectorParsingError, match="more than one tests section"):
        _fetch(document)


def test_unknown_root_child_fails():
    document = _valid_document(root_extra="<extra-section/>")
    with pytest.raises(CollectorParsingError, match="unexpected child of the root"):
        _fetch(document)


def test_missing_inventory_definition_fails():
    document = _valid_document(defs=[_vuln_definition(_SUFFIX, [_PKG_TEST_ID])])
    with pytest.raises(CollectorParsingError, match="exactly one inventory"):
        _fetch(document)


def test_multiple_inventory_definitions_fail():
    document = _valid_document(
        defs=[
            _inventory_definition(),
            _inventory_definition("oval:com.ubuntu.resolute:def:101"),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ]
    )
    with pytest.raises(CollectorParsingError, match="exactly one inventory"):
        _fetch(document)


def test_inventory_subtree_is_skipped_without_validation():
    # Inventory content is irrelevant; even odd children must not fail.
    inventory = (
        '<definition id="{}" version="100" class="inventory">'
        "<metadata><title>base</title><weird-element/></metadata>"
        '<criteria><criterion test_ref="does-not-exist"/></criteria>'
        "</definition>".format(_INVENTORY_ID)
    )
    document = _valid_document(
        defs=[inventory, _vuln_definition(_SUFFIX, [_PKG_TEST_ID])]
    )
    assert len(_fetch(document).records) == 1


def test_missing_vulnerability_definitions_fail():
    document = _valid_document(defs=[_inventory_definition()])
    with pytest.raises(CollectorParsingError, match="at least one vulnerability"):
        _fetch(document)


def test_kernel_only_feed_has_no_emittable_records():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_UNAME_TEST_ID]),
        ],
        tests=[_uname_test()],
        objects=[],
        states=[],
        variables=[],
    )
    with pytest.raises(CollectorParsingError, match="package criteria"):
        _fetch(document)


@pytest.mark.parametrize(
    ("def_kwargs", "match"),
    [
        (dict(definition_class="group"), "unsupported class"),
        (dict(definition_class=None), "unsupported class"),
        (dict(definition_id="oval:com.ubuntu.other:def:123"), "invalid id"),
        (dict(definition_id="oval:com.ubuntu.resolute:def:abc"), "invalid id"),
        (dict(emit_extend=False), "extend_definition elements"),
        (dict(extend_ref="oval:com.ubuntu.resolute:def:999"), "inventory definition"),
        (dict(applicability="false"), "applicability_check"),
        (dict(emit_title=False), "without a title"),
        (dict(emit_platform=False), "without a platform"),
        (dict(emit_description=False), "without a description"),
        (dict(emit_references=False), "without references"),
        (dict(top_operator="AND"), "top-level criteria with an operator"),
    ],
)
def test_definition_level_structural_failures(def_kwargs, match):
    criterion_refs = def_kwargs.pop("criterion_refs", [_PKG_TEST_ID])
    document = _valid_document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, criterion_refs, **def_kwargs),
        ]
    )
    with pytest.raises(CollectorParsingError, match=match):
        _fetch(document)


def test_definition_without_criteria_fails():
    document = _valid_document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, []),
        ]
    )
    with pytest.raises(CollectorParsingError, match="without criteria"):
        _fetch(document)


def test_duplicate_definition_ids_fail():
    document = _valid_document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ]
    )
    with pytest.raises(CollectorParsingError, match="duplicate definition id"):
        _fetch(document)


def test_duplicate_top_level_criteria_fail():
    definition = _mutate(
        _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        "</criteria></definition>",
        '</criteria><criteria><criterion test_ref="{}"/></criteria></definition>'.format(
            _PKG_TEST_ID
        ),
    )
    document = _valid_document(defs=[_inventory_definition(), definition])
    with pytest.raises(CollectorParsingError, match="more than one top-level criteria"):
        _fetch(document)


def test_nested_extend_definition_is_rejected():
    definition = (
        '<definition id="oval:com.ubuntu.resolute:def:{}" version="1" '
        'class="vulnerability"><metadata>'
        "<title>t</title>"
        "<affected><platform>p</platform></affected>"
        '<reference source="USN" ref_id="r" ref_url="https://example.com/r"/>'
        "<description>d</description>"
        '<advisory from="security@ubuntu.com"><severity>low</severity>'
        "<rights>r</rights><public_date>2025-06-15T10:30:00Z</public_date>"
        '<cve href="https://example.com" priority="low" public="20250615">'
        "CVE-2025-1</cve></advisory></metadata>"
        '<criteria><extend_definition definition_ref="{}" '
        'applicability_check="true"/><criteria operator="OR">'
        '<extend_definition definition_ref="{}" applicability_check="true"/>'
        "</criteria></criteria></definition>".format(
            _SUFFIX, _INVENTORY_ID, _INVENTORY_ID
        )
    )
    document = _valid_document(defs=[_inventory_definition(), definition])
    with pytest.raises(CollectorParsingError, match="direct child"):
        _fetch(document)


def test_unexpected_child_of_definitions_section_fails():
    document = _mutate(_valid_document(), "<definitions>", "<definitions><product/>")
    with pytest.raises(CollectorParsingError, match="unexpected child of the definitions"):
        _fetch(document)


@pytest.mark.parametrize(
    "removed_child",
    [
        "<severity>medium</severity>",
        "<rights>Copyright Ubuntu</rights>",
        "<public_date>2025-06-15T10:30:00Z</public_date>",
    ],
)
def test_advisory_missing_required_scalar_child_fails(removed_child):
    document = _mutate(_valid_document(), removed_child, "")
    with pytest.raises(CollectorParsingError, match="without a .* element"):
        _fetch(document)


def test_advisory_missing_cve_child_fails():
    document = _mutate(_valid_document(), _cve_element(), "")
    with pytest.raises(CollectorParsingError, match="without a cve element"):
        _fetch(document)


def test_advisory_without_from_attribute_fails():
    document = _mutate(_valid_document(), ' from="security@ubuntu.com"', "")
    with pytest.raises(CollectorParsingError, match="from attribute"):
        _fetch(document)


def test_advisory_with_empty_cve_text_fails():
    cve = _cve_element()
    emptied = cve[: cve.index(">") + 1] + "</cve>"
    document = _mutate(_valid_document(), cve, emptied)
    with pytest.raises(CollectorParsingError, match="cve element has no text"):
        _fetch(document)


def test_duplicate_advisory_cve_fails():
    document = _mutate(
        _valid_document(),
        "</advisory>",
        '<cve href="https://example.com" priority="low" public="20250615">'
        "CVE-2025-9</cve></advisory>",
    )
    with pytest.raises(CollectorParsingError, match="more than one cve element"):
        _fetch(document)


def test_unknown_advisory_child_fails():
    document = _mutate(
        _valid_document(), "</advisory>", "<proposal>draft</proposal></advisory>"
    )
    with pytest.raises(CollectorParsingError, match="unsupported advisory child"):
        _fetch(document)


def test_unsupported_metadata_child_fails():
    document = _mutate(
        _valid_document(), "</metadata>", "<notes>ignored</notes></metadata>"
    )
    with pytest.raises(CollectorParsingError, match="unsupported metadata element"):
        _fetch(document)


def test_unsupported_definition_child_fails():
    document = _mutate(
        _valid_document(), "</metadata>", "</metadata><signature/>"
    )
    with pytest.raises(CollectorParsingError, match="unsupported child of definition"):
        _fetch(document)


def test_duplicate_title_fails():
    document = _mutate(
        _valid_document(), "<affected>", "<title>Duplicate title</title><affected>"
    )
    with pytest.raises(CollectorParsingError, match="more than one title"):
        _fetch(document)


def test_duplicate_platform_fails():
    document = _mutate(
        _valid_document(),
        "</affected>",
        "<platform>Another platform</platform></affected>",
    )
    with pytest.raises(CollectorParsingError, match="more than one platform"):
        _fetch(document)


def test_duplicate_description_fails():
    document = _mutate(
        _valid_document(),
        "<affected>",
        "<description>Duplicate</description><affected>",
    )
    with pytest.raises(CollectorParsingError, match="more than one description"):
        _fetch(document)


def test_duplicate_advisory_fails():
    document = _mutate(
        _valid_document(),
        "</metadata>",
        '<advisory from="security@ubuntu.com"><severity>low</severity>'
        "<rights>r</rights><public_date>2025-06-15T10:30:00Z</public_date>"
        '<cve href="https://example.com" priority="low" public="20250615">'
        "CVE-2025-9</cve></advisory></metadata>",
    )
    with pytest.raises(CollectorParsingError, match="more than one advisory"):
        _fetch(document)


# -- criteria / test resolution failures -----------------------------------------


def test_dangling_test_reference_fails():
    document = _valid_document(
        defs=[
            _inventory_definition(),
            _vuln_definition(
                _SUFFIX, ["oval:com.ubuntu.resolute:t:missing"], comments=[None]
            ),
        ]
    )
    with pytest.raises(CollectorParsingError, match="dangling test reference"):
        _fetch(document)


def test_dpkg_test_missing_object_reference_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID, object_ref=None)],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="without an object reference"):
        _fetch(document)


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(check="none"),
        dict(existence="none exist"),
        dict(check="all"),
        dict(check="at least one", existence="none exist"),
    ],
)
def test_dpkg_test_unsupported_check_attributes_fail(kwargs):
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID, **kwargs)],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="unsupported check attributes"):
        _fetch(document)


def test_dpkg_test_unexpected_child_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID, extra_child="<linux:comment>x</linux:comment>")],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="unexpected child of dpkginfo_test"):
        _fetch(document)


def test_dangling_object_reference_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[
            _dpkg_test(
                _PKG_TEST_ID, object_ref="oval:com.ubuntu.resolute:o:missing"
            )
        ],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="object reference is missing"):
        _fetch(document)


def test_object_with_literal_package_name_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object(literal_name=True)],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="literal package names"):
        _fetch(document)


def test_object_name_without_var_ref_fails():
    object_xml = (
        '<linux:dpkginfo_object id="{}" version="1">'
        '<linux:name var_check="at least one"/></linux:dpkginfo_object>'.format(
            _OBJ_ID
        )
    )
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[object_xml],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="literal package names"):
        _fetch(document)


def test_object_unsupported_var_check_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object(var_check="all")],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="unsupported var_check"):
        _fetch(document)


def test_object_dangling_variable_reference_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object(var_ref="oval:com.ubuntu.resolute:v:missing")],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="variable reference is missing"):
        _fetch(document)


def test_duplicate_object_ids_fail():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object(), _dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="duplicate object id"):
        _fetch(document)


def test_state_evr_with_var_ref_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object()],
        states=[_dpkg_state(evr_var_ref="oval:com.ubuntu.resolute:v:x")],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="only literal versions"):
        _fetch(document)


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(datatype="string"),
        dict(operation="greater than or equal to"),
    ],
)
def test_state_evr_unsupported_attributes_fail(kwargs):
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object()],
        states=[_dpkg_state(**kwargs)],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="unsupported"):
        _fetch(document)


def test_state_without_evr_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object()],
        states=[_dpkg_state(emit_evr=False)],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="without an evr version"):
        _fetch(document)


def test_dangling_state_reference_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[
            _dpkg_test(
                _PKG_TEST_ID, state_ref="oval:com.ubuntu.resolute:s:missing"
            )
        ],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="state reference is missing"):
        _fetch(document)


def test_duplicate_state_ids_fail():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object()],
        states=[_dpkg_state(), _dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="duplicate state id"):
        _fetch(document)


def test_test_without_state_emits_null_version_and_operation():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID, state_ref=None)],
        objects=[_dpkg_object()],
        states=[],
        variables=[_const_variable()],
    )
    page = _fetch(document)
    packages = page.records[0].payload["packages"]
    assert all(
        pkg["fixed_version"] is None and pkg["operation"] is None
        for pkg in packages
    )


def test_constant_variable_unsupported_datatype_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable(datatype="xsd:string")],
    )
    with pytest.raises(CollectorParsingError, match="unsupported datatype"):
        _fetch(document)


def test_constant_variable_without_values_fails():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable(names=())],
    )
    with pytest.raises(CollectorParsingError, match="without values"):
        _fetch(document)


def test_duplicate_variable_ids_fail():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable(), _const_variable(names=("aria2",))],
    )
    with pytest.raises(CollectorParsingError, match="duplicate variable id"):
        _fetch(document)


def test_duplicate_test_ids_fail():
    document = _document(
        defs=[
            _inventory_definition(),
            _vuln_definition(_SUFFIX, [_PKG_TEST_ID]),
        ],
        tests=[_dpkg_test(_PKG_TEST_ID), _dpkg_test(_PKG_TEST_ID)],
        objects=[_dpkg_object()],
        states=[_dpkg_state()],
        variables=[_const_variable()],
    )
    with pytest.raises(CollectorParsingError, match="duplicate test id"):
        _fetch(document)


# -- constructor guards ----------------------------------------------------------


def test_constructor_rejects_invalid_arguments():
    with pytest.raises(TypeError):
        UbuntuOvalCollector(client="not-a-client")
    with pytest.raises(TypeError):
        UbuntuOvalCollector(network_policy="not-a-policy")