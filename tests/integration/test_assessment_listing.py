import pytest
from sqlalchemy import text

from security_agent.assessment.listing import (
    AssessmentListingError,
    list_assessments,
)
from security_agent.cli import main


NOW = "2026-01-02T03:04:05.123456Z"
LATER = "2026-01-02T04:05:06.123456Z"
FINGERPRINT = "a" * 64


def _seed_snapshot(engine, *, revision, sealed=True, created_at=NOW):
    with engine.begin() as connection:
        snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "SELECT id, :revision, :created_at FROM inventory_asset "
                "WHERE asset_key = 'default' RETURNING id"
            ),
            {"revision": revision, "created_at": created_at},
        ).scalar_one()
        if sealed:
            connection.execute(
                text(
                    "INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) "
                    "VALUES (:id, :sealed_at)"
                ),
                {"id": snapshot_id, "sealed_at": created_at},
            )
    return snapshot_id


def _seed_vulnerability(engine, cve_id=None):
    with engine.begin() as connection:
        vulnerability_id = connection.execute(
            text(
                "INSERT INTO vulnerability (created_at, updated_at) "
                "VALUES (:now, :now) RETURNING id"
            ),
            {"now": NOW},
        ).scalar_one()
        if cve_id is not None:
            connection.execute(
                text(
                    "INSERT INTO vulnerability_identifier "
                    "(vulnerability_id, namespace, value, created_at) "
                    "VALUES (:vulnerability, 'cve', :value, :now)"
                ),
                {"vulnerability": vulnerability_id, "value": cve_id, "now": NOW},
            )
    return vulnerability_id


def _seed_assessment(
    engine,
    *,
    snapshot_id,
    vulnerability_id,
    status="affected",
    reason_code="component_affected",
    summary="At least one component is affected.",
    evaluated_at=LATER,
    supersedes_assessment_id=None,
    fingerprint=FINGERPRINT,
):
    with engine.begin() as connection:
        return connection.execute(
            text(
                "INSERT INTO assessment "
                "(vulnerability_id, inventory_snapshot_id, status, policy_version, "
                "engine_version, engine_build_ref, input_fingerprint, "
                "fingerprint_scheme, decision_trace, reason_code, summary, "
                "supersedes_assessment_id, evaluated_at) "
                "VALUES (:vulnerability, :snapshot, :status, 'policy-v1', "
                "'engine-v1', NULL, :fingerprint, 'fingerprint-v1', '{}', "
                ":reason_code, :summary, :supersedes, :evaluated_at) "
                "RETURNING id"
            ),
            {
                "vulnerability": vulnerability_id,
                "snapshot": snapshot_id,
                "status": status,
                "fingerprint": fingerprint,
                "reason_code": reason_code,
                "summary": summary,
                "supersedes": supersedes_assessment_id,
                "evaluated_at": evaluated_at,
            },
        ).scalar_one()


def _configure_db(monkeypatch, database_path):
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(database_path))
    monkeypatch.setenv("SECURITY_AGENT_LOG_LEVEL", "INFO")


def test_lists_chain_heads_for_latest_sealed_snapshot(inventory_engine):
    snapshot_id = _seed_snapshot(inventory_engine, revision=1)
    # A newer but unsealed snapshot must not be selected by default.
    _seed_snapshot(inventory_engine, revision=2, sealed=False)

    cve_vulnerability = _seed_vulnerability(inventory_engine, "CVE-2026-1001")
    root_id = _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=cve_vulnerability,
        reason_code="outdated_reason",
        evaluated_at=NOW,
    )
    head_id = _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=cve_vulnerability,
        reason_code="fresh_reason",
        summary="line one\n  line two",
        evaluated_at=LATER,
        supersedes_assessment_id=root_id,
        fingerprint="b" * 64,
    )
    uncorrelated_vulnerability = _seed_vulnerability(inventory_engine)
    second_head_id = _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=uncorrelated_vulnerability,
        reason_code="component_affected",
        fingerprint="c" * 64,
    )

    with inventory_engine.connect() as connection:
        listing = list_assessments(connection)

    assert listing.snapshot is not None
    assert listing.snapshot.id == snapshot_id
    assert listing.snapshot.revision == 1
    assert listing.snapshot.sealed_at == NOW
    assert listing.total == 2
    assert [row.assessment_id for row in listing.rows] == [
        head_id,
        second_head_id,
    ]
    first = listing.rows[0]
    assert first.cve_id == "CVE-2026-1001"
    assert first.vulnerability_label == "CVE-2026-1001"
    assert first.reason_code == "fresh_reason"
    assert first.summary == "line one\n  line two"
    second = listing.rows[1]
    assert second.cve_id is None
    assert second.vulnerability_label == "vulnerability#{}".format(
        uncorrelated_vulnerability
    )


def test_default_snapshot_is_latest_sealed_by_revision(inventory_engine):
    older = _seed_snapshot(inventory_engine, revision=1)
    newer = _seed_snapshot(inventory_engine, revision=3)
    _seed_snapshot(inventory_engine, revision=4, sealed=False)

    older_vulnerability = _seed_vulnerability(inventory_engine, "CVE-2026-2001")
    _seed_assessment(
        inventory_engine,
        snapshot_id=older,
        vulnerability_id=older_vulnerability,
    )
    newer_vulnerability = _seed_vulnerability(inventory_engine, "CVE-2026-2002")
    newer_assessment = _seed_assessment(
        inventory_engine,
        snapshot_id=newer,
        vulnerability_id=newer_vulnerability,
    )

    with inventory_engine.connect() as connection:
        listing = list_assessments(connection)

    assert listing.snapshot is not None
    assert listing.snapshot.id == newer
    assert listing.snapshot.revision == 3
    assert listing.total == 1
    assert [row.assessment_id for row in listing.rows] == [newer_assessment]


def test_filters_status_cve_reason_and_limit(inventory_engine):
    snapshot_id = _seed_snapshot(inventory_engine, revision=1)
    first_vulnerability = _seed_vulnerability(inventory_engine, "CVE-2026-3001")
    second_vulnerability = _seed_vulnerability(inventory_engine, "CVE-2026-3002")
    third_vulnerability = _seed_vulnerability(inventory_engine)
    fourth_vulnerability = _seed_vulnerability(inventory_engine, "CVE-2026-3004")
    first_id = _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=first_vulnerability,
        reason_code="reason_one",
    )
    second_id = _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=second_vulnerability,
        reason_code="reason_two",
        fingerprint="b" * 64,
    )
    third_id = _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=third_vulnerability,
        reason_code="reason_three",
        fingerprint="c" * 64,
    )
    other_status_id = _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=fourth_vulnerability,
        status="not_affected",
        reason_code="not_in_scope",
        fingerprint="d" * 64,
    )

    with inventory_engine.connect() as connection:
        limited = list_assessments(connection, limit=2)
        by_cve = list_assessments(connection, cve_id="CVE-2026-3002")
        by_reason = list_assessments(connection, reason_code="reason_three")
        by_status = list_assessments(
            connection, status="not_affected", limit=10
        )
        missing_cve = list_assessments(connection, cve_id="CVE-2099-0000")

    assert limited.total == 3
    assert [row.assessment_id for row in limited.rows] == [first_id, second_id]
    assert by_cve.total == 1
    assert [row.assessment_id for row in by_cve.rows] == [second_id]
    assert by_reason.total == 1
    assert [row.assessment_id for row in by_reason.rows] == [third_id]
    assert by_status.total == 1
    assert [row.assessment_id for row in by_status.rows] == [other_status_id]
    assert missing_cve.total == 0
    assert missing_cve.rows == ()


def test_returns_empty_listing_when_no_sealed_snapshot_exists(inventory_engine):
    _seed_snapshot(inventory_engine, revision=1, sealed=False)

    with inventory_engine.connect() as connection:
        listing = list_assessments(connection)

    assert listing.snapshot is None
    assert listing.total == 0
    assert listing.rows == ()


def test_explicit_snapshot_selection_and_errors(inventory_engine):
    older = _seed_snapshot(inventory_engine, revision=1)
    newer = _seed_snapshot(inventory_engine, revision=2)
    unsealed = _seed_snapshot(inventory_engine, revision=3, sealed=False)
    vulnerability = _seed_vulnerability(inventory_engine, "CVE-2026-4001")
    older_assessment = _seed_assessment(
        inventory_engine,
        snapshot_id=older,
        vulnerability_id=vulnerability,
    )
    _seed_assessment(
        inventory_engine,
        snapshot_id=newer,
        vulnerability_id=vulnerability,
        fingerprint="b" * 64,
    )

    with inventory_engine.connect() as connection:
        explicit = list_assessments(
            connection, inventory_snapshot_id=older
        )
        with pytest.raises(AssessmentListingError, match="does not exist"):
            list_assessments(connection, inventory_snapshot_id=9999)
        with pytest.raises(AssessmentListingError, match="is not sealed"):
            list_assessments(connection, inventory_snapshot_id=unsealed)

    assert explicit.snapshot is not None
    assert explicit.snapshot.id == older
    assert [row.assessment_id for row in explicit.rows] == [older_assessment]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"status": "invalid"},
        {"inventory_snapshot_id": 0},
        {"inventory_snapshot_id": True},
        {"limit": 0},
        {"limit": True},
        {"cve_id": ""},
        {"cve_id": "   "},
        {"reason_code": ""},
        {"reason_code": 10},
    ],
)
def test_listing_validates_request(inventory_engine, kwargs):
    with inventory_engine.connect() as connection:
        with pytest.raises(ValueError):
            list_assessments(connection, **kwargs)


def test_listing_does_not_write(inventory_engine):
    snapshot_id = _seed_snapshot(inventory_engine, revision=1)
    vulnerability = _seed_vulnerability(inventory_engine, "CVE-2026-5001")
    _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=vulnerability,
    )
    tables = (
        "inventory_snapshot",
        "inventory_snapshot_seal",
        "vulnerability",
        "vulnerability_identifier",
        "assessment",
        "assessment_state_version",
        "outbox_message",
    )

    def counts():
        with inventory_engine.connect() as connection:
            return {
                table: connection.execute(
                    text("SELECT COUNT(*) FROM {}".format(table))
                ).scalar_one()
                for table in tables
            }

    before = counts()
    with inventory_engine.connect() as connection:
        list_assessments(connection)
    assert counts() == before


def test_cli_lists_affected_assessments_with_header(
    monkeypatch, inventory_database, inventory_engine, capsys
):
    _configure_db(monkeypatch, inventory_database)
    snapshot_id = _seed_snapshot(inventory_engine, revision=7)
    vulnerability = _seed_vulnerability(inventory_engine, "CVE-2026-6001")
    assessment_id = _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=vulnerability,
        reason_code="component_affected",
        summary="First line.\nSecond line.",
    )
    _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=vulnerability,
        status="not_affected",
        reason_code="not_in_scope",
        summary="Superseded by not affected.\nDetails.",
        fingerprint="b" * 64,
        supersedes_assessment_id=assessment_id,
    )

    result = main(["assessments", "list"])

    output = capsys.readouterr().out
    assert result == 0
    assert "Inventory snapshot: #{} revision=7 sealed_at={}".format(
        snapshot_id, NOW
    ) in output
    assert "Status: affected" in output
    assert "Assessments: total=0 displayed=0" in output

    # Querying the root status still excludes superseded chain nodes.
    result = main(["assessments", "list", "--status", "not_affected"])
    output = capsys.readouterr().out
    assert result == 0
    assert "Status: not_affected" in output
    assert "Assessments: total=1 displayed=1" in output
    assert "CVE-2026-6001" in output
    assert "reason=not_in_scope" in output
    assert "summary=Superseded by not affected. Details." in output


def test_cli_lists_filters_and_fallback_label(
    monkeypatch, inventory_database, inventory_engine, capsys
):
    _configure_db(monkeypatch, inventory_database)
    snapshot_id = _seed_snapshot(inventory_engine, revision=1)
    first = _seed_vulnerability(inventory_engine)
    second = _seed_vulnerability(inventory_engine, "CVE-2026-7002")
    _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=first,
        reason_code="reason_one",
    )
    _seed_assessment(
        inventory_engine,
        snapshot_id=snapshot_id,
        vulnerability_id=second,
        reason_code="reason_two",
        fingerprint="b" * 64,
    )

    result = main(["assessments", "list", "--limit", "1"])

    output = capsys.readouterr().out
    assert result == 0
    assert "Assessments: total=2 displayed=1" in output
    assert "vulnerability#{}".format(first) in output
    assert "CVE-2026-7002" not in output

    result = main(
        [
            "assessments",
            "list",
            "--cve-id",
            "CVE-2026-7002",
            "--reason-code",
            "reason_two",
        ]
    )
    output = capsys.readouterr().out
    assert result == 0
    assert "Assessments: total=1 displayed=1" in output
    assert "CVE-2026-7002" in output


def test_cli_reports_no_sealed_snapshot(
    monkeypatch, inventory_database, capsys
):
    _configure_db(monkeypatch, inventory_database)

    result = main(["assessments", "list"])

    assert result == 0
    assert "No sealed Inventory snapshot found." in capsys.readouterr().out


def test_cli_reports_missing_and_unsealed_snapshot(
    monkeypatch, inventory_database, inventory_engine, capsys
):
    _configure_db(monkeypatch, inventory_database)
    unsealed = _seed_snapshot(inventory_engine, revision=1, sealed=False)

    result = main(["assessments", "list", "--snapshot", "9999"])
    captured = capsys.readouterr()
    assert result == 1
    assert "Assessment listing failed" in captured.err
    assert "does not exist" in captured.err

    result = main(["assessments", "list", "--snapshot", str(unsealed)])
    captured = capsys.readouterr()
    assert result == 1
    assert "is not sealed" in captured.err


def test_cli_reports_missing_database_and_invalid_configuration(
    monkeypatch, tmp_path, capsys
):
    _configure_db(monkeypatch, tmp_path / "missing.sqlite3")

    result = main(["assessments", "list"])
    captured = capsys.readouterr()
    assert result == 2
    assert "not initialized" in captured.err

    monkeypatch.setenv("SECURITY_AGENT_LOG_LEVEL", "not-a-level")
    result = main(["assessments", "list"])
    captured = capsys.readouterr()
    assert result == 2
    assert "Invalid application configuration" in captured.err
