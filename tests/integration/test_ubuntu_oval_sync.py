"""End-to-end sync tests for the registered Ubuntu OVAL CVE source.

Drives the real application entry point, scheduler decision, lease/session
lifecycle, the real ``UbuntuOvalCollector`` (served a small synthetic OVAL
feed through ``httpx.MockTransport``) and the real extraction/persistence
flow, then asserts registration, multi-page pagination, correlation, claim
extraction and repeat-run idempotency.
"""

import bz2
from datetime import datetime, timedelta, timezone
import json

import httpx
import pytest
from sqlalchemy import select, text

from security_agent import application, cli
from security_agent.collectors import ubuntu_oval
from security_agent.collectors.ubuntu_oval import UBUNTU_OVAL_FEED_URL
from security_agent.config import Settings
from security_agent.sources.models import SourceRun
from security_agent.sync.clock import FakeClock
from security_agent.sync.errors import SyncExecutionError
from security_agent.sync.scheduler_models import ScheduleAction
from security_agent.vulnerability.models import (
    AffectedProductClaim,
    AffectedProductExtraction,
    Vulnerability,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)


NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)
SOURCE_CODE = "ubuntu_oval_cve_resolute"
_ORIGINAL_SETTINGS_FROM_ENV = Settings.from_env

_OVAL_NS_DECL = 'xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"'
_LINUX_NS_DECL = (
    'xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"'
)

_DEF_FIXED = "oval:com.ubuntu.resolute:def:2025000100000000"
_DEF_UNFIXED = "oval:com.ubuntu.resolute:def:2025000200000000"
_DEF_NO_CVE = "oval:com.ubuntu.resolute:def:2025000300000000"
_CVE_FIXED = "CVE-2025-12345"
_CVE_UNFIXED = "CVE-2025-54321"
_FIXED_EVR = "1:2.39-0ubuntu8.2"


# -- synthetic OVAL feed ---------------------------------------------------------


def _reference(source, ref_id):
    if source == "CVE":
        url = "https://www.cve.org/CVERecord?id={}".format(ref_id)
    else:
        url = "https://ubuntu.com/security/notices/{}".format(ref_id)
    return '<reference source="{s}" ref_id="{r}" ref_url="{u}"/>'.format(
        s=source, r=ref_id, u=url
    )


def _vuln_definition(definition_id, references, test_ref, comment):
    return (
        '<definition id="{did}" version="1" class="vulnerability">'
        "<metadata>"
        "<title>Advisory for {did}</title>"
        "<affected><platform>Ubuntu 26.04 LTS (resolute)</platform></affected>"
        "{refs}"
        "<description>One or more packages may be affected.</description>"
        '<advisory from="security@ubuntu.com">'
        "<severity>medium</severity>"
        "<rights>Copyright Ubuntu</rights>"
        "<public_date>2025-06-15T10:30:00Z</public_date>"
        "<bug>https://launchpad.net/bugs/1</bug>"
        '<cve href="https://ubuntu.com/security/CVE-2025-00001" '
        'priority="medium" public="20250615">CVE-2025-00001</cve>'
        "</advisory>"
        "</metadata>"
        '<criteria>'
        '<extend_definition definition_ref="oval:com.ubuntu.resolute:def:100" '
        'applicability_check="true"/>'
        '<criterion test_ref="{test}" comment="{comment}"/>'
        "</criteria>"
        "</definition>".format(
            did=definition_id,
            refs="".join(references),
            test=test_ref,
            comment=comment,
        )
    )


def _dpkg_test(test_id, object_ref, state_ref=None):
    xml = (
        '<linux:dpkginfo_test id="{tid}" version="1" check="at least one" '
        'check_existence="at_least_one_exists">'.format(tid=test_id)
    )
    xml += '<linux:object object_ref="{o}"/>'.format(o=object_ref)
    if state_ref is not None:
        xml += '<linux:state state_ref="{s}"/>'.format(s=state_ref)
    return xml + "</linux:dpkginfo_test>"


def _dpkg_object(object_id, var_ref):
    return (
        '<linux:dpkginfo_object id="{o}" version="1">'
        '<linux:name var_ref="{v}" var_check="at least one"/>'
        "</linux:dpkginfo_object>".format(o=object_id, v=var_ref)
    )


def _constant_variable(var_id, name):
    return (
        '<constant_variable id="{v}" version="1" datatype="string">'
        "<value>{name}</value>"
        "</constant_variable>".format(v=var_id, name=name)
    )


def _feed_xml():
    """Three package-carrying definitions: fixed, unfixed, and no CVE reference."""
    definitions = "".join(
        [
            '<definition id="oval:com.ubuntu.resolute:def:100" version="100" class="inventory"/>',
            _vuln_definition(
                _DEF_FIXED,
                [_reference("CVE", _CVE_FIXED), _reference("USN", "USN-1234-1")],
                "oval:com.ubuntu.resolute:t:1",
                "curl source package in resolute, might be affected and may need fixing.",
            ),
            _vuln_definition(
                _DEF_UNFIXED,
                [_reference("CVE", _CVE_UNFIXED)],
                "oval:com.ubuntu.resolute:t:2",
                "wget source package in resolute, might be affected and may need fixing.",
            ),
            _vuln_definition(
                _DEF_NO_CVE,
                [_reference("USN", "USN-9999-1")],
                "oval:com.ubuntu.resolute:t:3",
                "aria2 source package in resolute, might be affected and may need fixing.",
            ),
        ]
    )
    tests = "".join(
        [
            _dpkg_test(
                "oval:com.ubuntu.resolute:t:1",
                "oval:com.ubuntu.resolute:o:1",
                "oval:com.ubuntu.resolute:s:1",
            ),
            _dpkg_test("oval:com.ubuntu.resolute:t:2", "oval:com.ubuntu.resolute:o:2"),
            _dpkg_test("oval:com.ubuntu.resolute:t:3", "oval:com.ubuntu.resolute:o:3"),
        ]
    )
    objects = "".join(
        [
            _dpkg_object("oval:com.ubuntu.resolute:o:1", "oval:com.ubuntu.resolute:v:1"),
            _dpkg_object("oval:com.ubuntu.resolute:o:2", "oval:com.ubuntu.resolute:v:2"),
            _dpkg_object("oval:com.ubuntu.resolute:o:3", "oval:com.ubuntu.resolute:v:3"),
        ]
    )
    states = (
        '<linux:dpkginfo_state id="oval:com.ubuntu.resolute:s:1" version="1">'
        '<linux:evr datatype="debian_evr_string" operation="less than">{evr}'
        "</linux:evr></linux:dpkginfo_state>".format(evr=_FIXED_EVR)
    )
    variables = "".join(
        [
            _constant_variable("oval:com.ubuntu.resolute:v:1", "curl"),
            _constant_variable("oval:com.ubuntu.resolute:v:2", "wget"),
            _constant_variable("oval:com.ubuntu.resolute:v:3", "aria2"),
        ]
    )
    return (
        "<oval_definitions {oval} {linux}>"
        "<generator/>"
        "<definitions>{definitions}</definitions>"
        "<tests>{tests}</tests>"
        "<objects>{objects}</objects>"
        "<states>{states}</states>"
        "<variables>{variables}</variables>"
        "</oval_definitions>".format(
            oval=_OVAL_NS_DECL,
            linux=_LINUX_NS_DECL,
            definitions=definitions,
            tests=tests,
            objects=objects,
            states=states,
            variables=variables,
        )
    )


# -- test scaffolding -------------------------------------------------------------


def _settings(database_path):
    return Settings.from_env({"SECURITY_AGENT_DATABASE_PATH": str(database_path)})


def _enable_source(engine, *, last_success_at=None):
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE source SET enabled=1 WHERE code=:code"),
            {"code": SOURCE_CODE},
        )
        connection.execute(
            text(
                "UPDATE source_sync_state SET last_success_at=:last_success_at "
                "WHERE source_id=(SELECT id FROM source WHERE code=:code)"
            ),
            {"code": SOURCE_CODE, "last_success_at": last_success_at},
        )


def _mock_http(monkeypatch, handler):
    clients = []
    original_client = httpx.Client

    def factory(_settings):
        client = original_client(transport=httpx.MockTransport(handler))
        clients.append(client)
        return client

    monkeypatch.setattr(application, "create_ubuntu_oval_http_client", factory)
    return clients


def _scalar(engine, statement, **params):
    with engine.connect() as connection:
        return connection.execute(text(statement), params).all()


def _claim_rows(engine):
    with engine.connect() as connection:
        return connection.execute(
            select(
                AffectedProductClaim.product,
                AffectedProductClaim.vendor,
                AffectedProductClaim.vulnerable,
                AffectedProductClaim.ecosystem,
                AffectedProductClaim.version_scheme,
                AffectedProductClaim.upper_version,
                AffectedProductClaim.upper_inclusive,
                AffectedProductClaim.parser_status,
                AffectedProductClaim.source_locator,
                AffectedProductClaim.configuration_context,
            ).order_by(AffectedProductClaim.id)
        ).all()


def _run_counts(engine):
    with engine.connect() as connection:
        return (
            len(connection.execute(select(Vulnerability.id)).all()),
            len(connection.execute(select(VulnerabilityIdentifier.id)).all()),
            len(connection.execute(select(VulnerabilitySourceRecord.id)).all()),
            len(connection.execute(select(AffectedProductExtraction.id)).all()),
            len(connection.execute(select(AffectedProductClaim.id)).all()),
        )


def _record_rows(engine):
    return _scalar(
        engine,
        "SELECT record.external_record_id, revision.revision_number "
        "FROM source_record AS record "
        "JOIN source_record_revision AS revision "
        "ON revision.source_record_id=record.id "
        "WHERE record.source_id=(SELECT id FROM source WHERE code=:code) "
        "ORDER BY record.external_record_id, revision.revision_number",
        code=SOURCE_CODE,
    )


def _state_row(engine):
    return _scalar(
        engine,
        "SELECT status, last_success_at, cursor FROM source_sync_state "
        "WHERE source_id=(SELECT id FROM source WHERE code=:code)",
        code=SOURCE_CODE,
    )[0]


# -- tests --------------------------------------------------------------------------


def test_ubuntu_oval_source_is_registered_disabled_by_default(inventory_engine):
    row = _scalar(
        inventory_engine,
        "SELECT source.name, source.source_type, source.provider, source.enabled, "
        "source_sync_state.status FROM source "
        "JOIN source_sync_state ON source_sync_state.source_id=source.id "
        "WHERE source.code=:code",
        code=SOURCE_CODE,
    )[0]
    assert row == (
        "Ubuntu OVAL CVE (Resolute)",
        "vendor_advisory",
        "Canonical",
        0,
        "never_run",
    )


def test_disabled_ubuntu_oval_source_is_skipped_without_creating_http_client(
    inventory_database, inventory_engine, monkeypatch
):
    _mock_http(
        monkeypatch,
        lambda _request: pytest.fail("disabled source made a request"),
    )

    result = application.run_ubuntu_oval_sync(_settings(inventory_database))

    assert result.decision.action is ScheduleAction.SOURCE_DISABLED
    assert result.decision.reason == "source_disabled"
    assert result.sync_result is None


def test_initial_multi_page_snapshot_correlates_and_extracts_claims(
    inventory_database, inventory_engine, monkeypatch
):
    _enable_source(inventory_engine)
    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    # Two records on the first page force a checkpointed multi-page session.
    monkeypatch.setattr(ubuntu_oval, "UBUNTU_OVAL_PAGE_SIZE", 2)
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, content=bz2.compress(_feed_xml().encode()))

    clients = _mock_http(monkeypatch, handler)

    result = application.run_ubuntu_oval_sync(_settings(inventory_database))

    assert result.decision.action is ScheduleAction.START_INITIAL
    assert result.decision.reason == "initial_ubuntu_oval_snapshot_not_completed"
    assert result.sync_result is not None
    assert result.sync_result.session_pending is False
    assert result.sync_result.records_received == 3
    assert result.sync_result.records_created == 3
    # One HTTP download serves both pages: the collector's session cache
    # answers the continuation page within the same session.
    assert len(requests) == 1
    assert requests[0].url == UBUNTU_OVAL_FEED_URL
    assert clients[-1].is_closed

    # Records and revisions: three definitions, one revision each.
    assert [row[0] for row in _record_rows(inventory_engine)] == [
        _DEF_FIXED,
        _DEF_UNFIXED,
        _DEF_NO_CVE,
    ]
    assert all(row[1] == 1 for row in _record_rows(inventory_engine))

    # Correlation: only the two CVE-referenced definitions become
    # Vulnerabilities; the USN-only record stores without claims.
    vulnerabilities, identifiers, links, extractions, claims = _run_counts(
        inventory_engine
    )
    assert (vulnerabilities, identifiers, links) == (2, 2, 2)

    with inventory_engine.connect() as connection:
        cve_values = sorted(
            row[0]
            for row in connection.execute(
                select(VulnerabilityIdentifier.value).where(
                    VulnerabilityIdentifier.namespace == "cve"
                )
            )
        )
    assert cve_values == sorted([_CVE_FIXED, _CVE_UNFIXED])

    # Extraction flow: one completed extraction per correlated record.
    with inventory_engine.connect() as connection:
        extraction_rows = connection.execute(
            select(
                AffectedProductExtraction.extractor_code,
                AffectedProductExtraction.extractor_version,
                AffectedProductExtraction.status,
                AffectedProductExtraction.claims_count,
            ).order_by(AffectedProductExtraction.id)
        ).all()
    assert tuple(extraction_rows) == (
        ("ubuntu-oval-affected-products", "1", "completed", 1),
        ("ubuntu-oval-affected-products", "1", "completed", 1),
    )

    # Claims: fixed bound for curl, assertion-free for wget.
    claim_rows = _claim_rows(inventory_engine)
    assert len(claim_rows) == claims == 2

    fixed = next(row for row in claim_rows if row[0] == "curl")
    assert fixed[1] == "Canonical"
    assert fixed[2] is True
    assert fixed[3] == "ubuntu:26.04"
    assert fixed[4] == "dpkg"
    assert fixed[5] == _FIXED_EVR
    assert fixed[6] is False  # exclusive upper bound
    assert fixed[7] == "parsed"
    assert fixed[8] == "/packages/0"
    context = fixed[9]
    assert context["source"] == "ubuntu_oval"
    assert context["definition_id"] == _DEF_FIXED
    assert context["cve"] == _CVE_FIXED
    assert context["source_package"] == "curl"
    assert len(context["usn_references"]) == 1

    unfixed = next(row for row in claim_rows if row[0] == "wget")
    assert unfixed[5] is None
    assert unfixed[6] is None
    assert unfixed[2] is True
    assert unfixed[3] == "ubuntu:26.04"
    assert unfixed[4] == "dpkg"
    assert unfixed[7] == "parsed"
    assert unfixed[9]["cve"] == _CVE_UNFIXED

    # Successful terminal snapshot: state succeeded, cursor cleared.
    status, last_success_at, cursor = _state_row(inventory_engine)
    assert status == "succeeded"
    assert last_success_at is not None
    assert cursor is None


def test_repeated_snapshot_with_unchanged_feed_creates_no_duplicate_revisions_or_claims(
    inventory_database, inventory_engine, monkeypatch
):
    _enable_source(inventory_engine)
    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    monkeypatch.setattr(ubuntu_oval, "UBUNTU_OVAL_PAGE_SIZE", 2)
    feed = bz2.compress(_feed_xml().encode())
    _mock_http(monkeypatch, lambda _request: httpx.Response(200, content=feed))

    first = application.run_ubuntu_oval_sync(_settings(inventory_database))
    assert first.sync_result is not None
    assert first.sync_result.records_created == 3
    before = _run_counts(inventory_engine)
    revisions_before = _record_rows(inventory_engine)

    # Make the next snapshot due, then re-run with byte-identical content.
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE source_sync_state SET last_success_at=:last_success "
                "WHERE source_id=(SELECT id FROM source WHERE code=:code)"
            ),
            {
                "code": SOURCE_CODE,
                "last_success": (NOW - timedelta(days=1)).isoformat(),
            },
        )

    second = application.run_ubuntu_oval_sync(_settings(inventory_database))

    assert second.decision.action is ScheduleAction.START_FULL_SNAPSHOT
    assert second.decision.reason == "ubuntu_oval_full_snapshot_interval_elapsed"
    assert second.sync_result is not None
    assert second.sync_result.records_created == 0
    assert second.sync_result.records_updated == 0

    # No duplicate revisions and no duplicate claims/extractions.
    assert _run_counts(inventory_engine) == before
    assert _record_rows(inventory_engine) == revisions_before
    assert all(row[1] == 1 for row in _record_rows(inventory_engine))

    status, _, cursor = _state_row(inventory_engine)
    assert status == "succeeded"
    assert cursor is None


def test_malformed_feed_fails_run_and_preserves_last_success(
    inventory_database, inventory_engine, monkeypatch
):
    previous_success = "2026-01-09T00:00:00Z"
    _enable_source(inventory_engine, last_success_at=previous_success)
    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    clients = _mock_http(
        monkeypatch,
        lambda _request: httpx.Response(
            200, content=bz2.compress(b"<oval_definitions>broken")
        ),
    )

    with pytest.raises(SyncExecutionError) as exc_info:
        application.run_ubuntu_oval_sync(_settings(inventory_database))

    assert exc_info.value.error_code == "COLLECTOR_PARSING_ERROR"
    assert clients[0].is_closed
    assert _record_rows(inventory_engine) == []

    status, last_success_at, cursor = _state_row(inventory_engine)
    assert status == "failed"
    assert last_success_at == previous_success
    assert cursor is None

def _run_cli(monkeypatch, database_path, argv):
    settings = _ORIGINAL_SETTINGS_FROM_ENV(
        {"SECURITY_AGENT_DATABASE_PATH": str(database_path)}
    )
    monkeypatch.setattr(
        cli.Settings,
        "from_env",
        classmethod(lambda cls: settings),
    )
    monkeypatch.setattr(cli, "configure_logging", lambda _level: None)
    return cli.main(argv)


def test_cli_sync_ubuntu_oval_initial_snapshot_and_repeat_skip(
    inventory_database, inventory_engine, monkeypatch, capsys
):
    _enable_source(inventory_engine)
    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    monkeypatch.setattr(ubuntu_oval, "UBUNTU_OVAL_PAGE_SIZE", 2)
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, content=bz2.compress(_feed_xml().encode()))

    _mock_http(monkeypatch, handler)

    first = _run_cli(
        monkeypatch, inventory_database, ["sync", "ubuntu_oval"]
    )

    first_output = capsys.readouterr()
    assert first == 0
    assert "Ubuntu OVAL synchronization completed." in first_output.out
    assert "Run ID:" in first_output.out
    assert "Records received: 3" in first_output.out
    assert "Created: 3" in first_output.out
    assert len(requests) == 1
    assert requests[0].url == UBUNTU_OVAL_FEED_URL
    status, last_success_at, cursor = _state_row(inventory_engine)
    assert status == "succeeded"
    assert last_success_at is not None
    assert cursor is None

    second = _run_cli(
        monkeypatch, inventory_database, ["sync", "ubuntu-oval"]
    )

    second_output = capsys.readouterr()
    assert second == 0
    assert "Ubuntu OVAL synchronization skipped." in second_output.out
    assert "Action: NOT_DUE" in second_output.out
    assert "Reason: ubuntu_oval_full_snapshot_not_due" in second_output.out
    assert len(requests) == 1
    assert len(_record_rows(inventory_engine)) == 3


def test_cli_sync_ubuntu_oval_disabled_source_makes_no_request(
    inventory_database, monkeypatch, capsys
):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, content=b"unexpected")

    _mock_http(monkeypatch, handler)

    result = _run_cli(
        monkeypatch, inventory_database, ["sync", "ubuntu_oval"]
    )

    captured = capsys.readouterr()
    assert result == 0
    assert "Ubuntu OVAL synchronization skipped." in captured.out
    assert "Action: SOURCE_DISABLED" in captured.out
    assert "Reason: source_disabled" in captured.out
    assert requests == []


def test_cli_sync_ubuntu_oval_until_complete_reports_terminal_summary(
    inventory_database, inventory_engine, monkeypatch, capsys
):
    _enable_source(inventory_engine)
    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    monkeypatch.setattr(ubuntu_oval, "UBUNTU_OVAL_PAGE_SIZE", 2)
    _mock_http(
        monkeypatch,
        lambda _request: httpx.Response(
            200, content=bz2.compress(_feed_xml().encode())
        ),
    )

    result = _run_cli(
        monkeypatch,
        inventory_database,
        ["sync", "ubuntu_oval", "--until-complete"],
    )

    captured = capsys.readouterr()
    assert result == 0
    assert "Ubuntu OVAL synchronization pass 1." in captured.out
    assert "Runs: 1" in captured.out
    assert "Records received: 3" in captured.out
    assert "Session status: complete" in captured.out


def test_cli_sync_ubuntu_oval_malformed_feed_exits_two_and_preserves_state(
    inventory_database, inventory_engine, monkeypatch, capsys
):
    previous_success = "2026-01-09T00:00:00Z"
    _enable_source(inventory_engine, last_success_at=previous_success)
    monkeypatch.setattr(application, "SystemClock", lambda: FakeClock(NOW))
    clients = _mock_http(
        monkeypatch,
        lambda _request: httpx.Response(
            200, content=bz2.compress(b"<oval_definitions>broken")
        ),
    )

    result = _run_cli(
        monkeypatch, inventory_database, ["sync", "ubuntu_oval"]
    )

    captured = capsys.readouterr()
    assert result == 2
    assert "Ubuntu OVAL synchronization failed" in captured.err
    assert "COLLECTOR_PARSING_ERROR" in captured.err
    assert clients[0].is_closed
    assert _record_rows(inventory_engine) == []
    status, last_success_at, cursor = _state_row(inventory_engine)
    assert status == "failed"
    assert last_success_at == previous_success
    assert cursor is None
