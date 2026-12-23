"""Integration tests for the Ubuntu-scope assessment runner (matrix F and G).

Every scenario runs the production pipeline end to end against a temporary
database: seeded vulnerability/records/claims, a sealed Inventory snapshot via
the production inventory store, and ``application.run_ubuntu_assessment``.
"""

import json
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import insert, select

from security_agent import application
from security_agent.cli import main
from security_agent.config import Settings
from security_agent.inventory import store as inventory_store
from security_agent.outbox.models import OutboxMessage
from security_agent.sources.models import (
    Source,
    SourceRecord,
    SourceRecordRevision,
    SourceRun,
)
from security_agent.vulnerability.models import (
    AffectedProductClaim,
    AffectedProductExtraction,
    Assessment,
    AssessmentInput,
    Vulnerability,
    VulnerabilityIdentifier,
    VulnerabilitySourceRecord,
)

ROOT = Path(__file__).parents[2]
NOW = "2026-02-03T04:05:06.123456Z"

UBUNTU_EXTRACTOR = "ubuntu-oval-affected-products"
NVD_EXTRACTOR = "nvd-cpe"
UBUNTU_ECO = "ubuntu:26.04"


def _upgrade(database_path):
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location", str(ROOT / "src" / "security_agent" / "migrations")
    )
    config.attributes["database_path"] = str(database_path.resolve())
    command.upgrade(config, "head")


def _settings(database_path):
    return Settings(database_path=database_path, log_level="INFO")


def _run(database_path, **kwargs):
    return application.run_ubuntu_assessment(_settings(database_path), **kwargs)


def _source_id(connection, code):
    return connection.execute(
        select(Source.id).where(Source.code == code)
    ).scalar_one()


def _seed_vulnerability(connection, *, cve_id):
    vulnerability_id = connection.execute(
        insert(Vulnerability.__table__)
        .values(created_at=NOW, updated_at=NOW)
        .returning(Vulnerability.id)
    ).scalar_one()
    identifier_id = connection.execute(
        insert(VulnerabilityIdentifier.__table__)
        .values(
            vulnerability_id=vulnerability_id,
            namespace="cve",
            value=cve_id,
            created_at=NOW,
        )
        .returning(VulnerabilityIdentifier.id)
    ).scalar_one()
    return vulnerability_id, identifier_id


def _seed_record(connection, *, source_code, vulnerability_id, identifier_id, external_id):
    source_id = _source_id(connection, source_code)
    run_id = connection.execute(
        insert(SourceRun.__table__)
        .values(
            source_id=source_id,
            started_at=NOW,
            finished_at=NOW,
            status="succeeded",
            records_received=1,
            records_processed=1,
            records_created=1,
            records_updated=0,
        )
        .returning(SourceRun.id)
    ).scalar_one()
    record_id = connection.execute(
        insert(SourceRecord.__table__)
        .values(source_id=source_id, external_record_id=external_id, created_at=NOW)
        .returning(SourceRecord.id)
    ).scalar_one()
    revision_id = _seed_revision(
        connection,
        record_id=record_id,
        source_id=source_id,
        run_id=run_id,
        revision_number=1,
    )
    correlation_id = connection.execute(
        insert(VulnerabilitySourceRecord.__table__)
        .values(
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            source_record_revision_id=revision_id,
            vulnerability_identifier_id=identifier_id,
            created_at=NOW,
        )
        .returning(VulnerabilitySourceRecord.id)
    ).scalar_one()
    return record_id, revision_id, correlation_id, source_id, run_id


def _seed_revision(connection, *, record_id, source_id, run_id, revision_number):
    return connection.execute(
        insert(SourceRecordRevision.__table__)
        .values(
            source_record_id=record_id,
            source_run_id=run_id,
            source_id=source_id,
            revision_number=revision_number,
            content_hash="d" * 64 if revision_number == 1 else "e" * 64,
            hash_scheme="json-canonical-v1",
            payload_json=json.dumps({"revision": revision_number}),
            observed_at=NOW,
        )
        .returning(SourceRecordRevision.id)
    ).scalar_one()


def _seed_extraction(connection, *, record_id, revision_id, extractor_code, claims_count):
    return connection.execute(
        insert(AffectedProductExtraction.__table__)
        .values(
            source_record_id=record_id,
            source_record_revision_id=revision_id,
            extractor_code=extractor_code,
            extractor_version="1",
            status="completed",
            claims_count=claims_count,
            completed_at=NOW,
            created_at=NOW,
        )
        .returning(AffectedProductExtraction.id)
    ).scalar_one()


def _seed_ubuntu_claims(
    connection,
    *,
    vulnerability_id,
    record_id,
    revision_id,
    extraction_id,
    products,
    upper_version="1.2.4",
):
    for index, product in enumerate(products):
        connection.execute(
            insert(AffectedProductClaim.__table__)
            .values(
                vulnerability_id=vulnerability_id,
                source_record_id=record_id,
                source_record_revision_id=revision_id,
                extraction_id=extraction_id,
                vendor="Canonical",
                product=product,
                vulnerable=1,
                cpe_2_3=None,
                ecosystem=UBUNTU_ECO,
                package_identifier=None,
                version_scheme="dpkg",
                version_expression=None,
                lower_version=None,
                lower_inclusive=None,
                upper_version=upper_version,
                upper_inclusive=0,
                fixed_versions=None,
                parser_status="parsed",
                source_locator="/packages/{}".format(index),
                configuration_context={"source": "ubuntu_oval"},
                created_at=NOW,
            )
        )


def _seed_nvd_claim(
    connection,
    *,
    vulnerability_id,
    record_id,
    revision_id,
    extraction_id,
    vendor="canonical",
    product="nginx",
    vulnerable=1,
    cpe_2_3="cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
    upper_version="1.2.4",
    upper_inclusive=0,
    parser_status="parsed",
    source_locator="/configurations/0/nodes/0/cpeMatch/0",
    configuration_context=None,
):
    return connection.execute(
        insert(AffectedProductClaim.__table__)
        .values(
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            source_record_revision_id=revision_id,
            extraction_id=extraction_id,
            vendor=vendor,
            product=product,
            vulnerable=vulnerable,
            cpe_2_3=cpe_2_3,
            ecosystem=None,
            package_identifier=None,
            version_scheme="cpe-2.3",
            version_expression=None,
            lower_version=None,
            lower_inclusive=None,
            upper_version=upper_version,
            upper_inclusive=upper_inclusive,
            fixed_versions=None,
            parser_status=parser_status,
            source_locator=source_locator,
            configuration_context=(
                {"configuration_index": 0}
                if configuration_context is None
                else configuration_context
            ),
            created_at=NOW,
        )
        .returning(AffectedProductClaim.id)
    ).scalar_one()


def _seed_unfixed_ubuntu_claim(connection, *, vulnerability_id, record_id, revision_id, extraction_id):
    connection.execute(
        insert(AffectedProductClaim.__table__)
        .values(
            vulnerability_id=vulnerability_id,
            source_record_id=record_id,
            source_record_revision_id=revision_id,
            extraction_id=extraction_id,
            vendor="Canonical",
            product="nginx",
            vulnerable=1,
            cpe_2_3=None,
            ecosystem=UBUNTU_ECO,
            package_identifier=None,
            version_scheme="dpkg",
            version_expression=None,
            lower_version=None,
            lower_inclusive=None,
            upper_version=None,
            upper_inclusive=None,
            fixed_versions=None,
            parser_status="parsed",
            source_locator="/packages/0",
            configuration_context={"source": "ubuntu_oval"},
            created_at=NOW,
        )
    )


def _set_inventory(
    engine,
    *,
    os_name="Ubuntu",
    os_version="26.04",
    nginx_version="1.2.3",
    nginx_presence="present",
):
    inventory_store.set_os(engine, "present", os_name, os_version, "test://inventory")
    if nginx_presence == "present":
        inventory_store.set_nginx(
            engine,
            "present",
            package_name="nginx",
            package_version=nginx_version,
            installation_source="apt",
            source_reference="test://inventory",
        )
    else:
        inventory_store.set_nginx(
            engine, nginx_presence, source_reference="test://inventory"
        )


def _assessments(engine):
    with engine.connect() as connection:
        return connection.execute(
            select(
                Assessment.id,
                Assessment.status,
                Assessment.reason_code,
                Assessment.policy_version,
                Assessment.decision_trace,
                Assessment.input_fingerprint,
                Assessment.supersedes_assessment_id,
            ).order_by(Assessment.id)
        ).mappings().all()


def _outbox(engine):
    with engine.connect() as connection:
        return connection.execute(
            select(
                OutboxMessage.id,
                OutboxMessage.event_key,
                OutboxMessage.channel,
                OutboxMessage.status,
            ).order_by(OutboxMessage.id)
        ).mappings().all()


# ---------------------------------------------------------------------------
# F1: single-Claim definition, out of range, zero exclusions -> not_affected
# ---------------------------------------------------------------------------


def test_single_claim_out_of_range_is_not_affected(tmp_path):
    database = tmp_path / "f1.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90001"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:1",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx"],
            )
        _set_inventory(engine, nginx_version="1.2.5")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.skipped is False
        assert result.persisted is True
        assert result.status == "not_affected"
        assert result.guard_applied is False
        assert result.excluded_claims == 0
        assert _outbox(engine) == []

        assessments = _assessments(engine)
        assert len(assessments) == 1
        assert assessments[0]["status"] == "not_affected"
        assert assessments[0]["supersedes_assessment_id"] is None
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# F2: real-feed shape (nginx + siblings), out of range -> guard -> unknown
# ---------------------------------------------------------------------------


def test_sibling_packages_block_negative_verdict(tmp_path):
    database = tmp_path / "f2.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90002"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:2",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=3,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx", "nginx-common", "openssl"],
            )
        _set_inventory(engine, nginx_version="1.2.5")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.skipped is False
        assert result.persisted is True
        assert result.status == "unknown"
        assert result.reason_code == "product_scope_excluded_claims"
        assert result.guard_applied is True
        assert result.excluded_claims == 2
        assert _outbox(engine) == []

        assessments = _assessments(engine)
        assert len(assessments) == 1
        stored = assessments[0]
        assert stored["status"] == "unknown"
        trace = stored["decision_trace"]
        assert trace["guard"]["applied"] is True
        assert trace["guard"]["original_status"] == "not_affected"
        assert trace["guard"]["final_status"] == "unknown"
        assert trace["guard"]["excluded_claims"] == 2
        ubuntu_rows = [
            row
            for row in trace["scope"]["records"]
            if row["source_code"] == "ubuntu_oval_cve_resolute"
        ]
        assert ubuntu_rows[0]["stored_claims"] == 3
        assert ubuntu_rows[0]["selected_claims"] == 1
        assert ubuntu_rows[0]["excluded_claims"] == 2
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# F3: nginx in range -> affected despite excluded siblings (+ outbox row)
# ---------------------------------------------------------------------------


def test_in_range_nginx_is_affected_despite_excluded_siblings(tmp_path):
    database = tmp_path / "f3.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90003"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:3",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=3,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx", "nginx-common", "openssl"],
            )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.persisted is True
        assert result.status == "affected"
        assert result.guard_applied is False
        assert result.excluded_claims == 2

        messages = _outbox(engine)
        assert len(messages) == 1
        assert messages[0]["channel"] == "telegram"
        assert messages[0]["status"] == "pending"
        assert messages[0]["event_key"].startswith("assessment-notification:v2:")
        assert len(messages[0]["event_key"]) <= 256

        trace = _assessments(engine)[0]["decision_trace"]
        assert trace["guard"]["applied"] is False
        assert trace["guard"]["excluded_claims"] == 2
        assert trace["aggregation"]["status"] == "affected"
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# F4: mixed NVD + Ubuntu records; exclusions counted from Ubuntu only
# ---------------------------------------------------------------------------


def test_nvd_ecosystem_exclusions_are_not_counted(tmp_path):
    database = tmp_path / "f4.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90004"
            )
            ubuntu_record, ubuntu_revision, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:4",
            )
            ubuntu_extraction = _seed_extraction(
                connection,
                record_id=ubuntu_record,
                revision_id=ubuntu_revision,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=ubuntu_record,
                revision_id=ubuntu_revision,
                extraction_id=ubuntu_extraction,
                products=["nginx"],
            )
            nvd_record, nvd_revision, *_ = _seed_record(
                connection,
                source_code="nvd",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="CVE-2026-90004",
            )
            nvd_extraction = _seed_extraction(
                connection,
                record_id=nvd_record,
                revision_id=nvd_revision,
                extractor_code=NVD_EXTRACTOR,
                claims_count=1,
            )
            _seed_nvd_claim(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=nvd_record,
                revision_id=nvd_revision,
                extraction_id=nvd_extraction,
            )
        _set_inventory(engine, nginx_version="1.2.5")

        result = _run(database, vulnerability_id=vulnerability_id)
        # The NVD Claim is selected (no ecosystem filter) but contextual, so it
        # contributes zero exclusions; the single Ubuntu Claim was fully
        # evaluated, so the negative stands.
        assert result.status == "not_affected"
        assert result.excluded_claims == 0
        assert result.guard_applied is False

        trace = _assessments(engine)[0]["decision_trace"]
        rows = {
            row["source_code"]: row for row in trace["scope"]["records"]
        }
        assert rows["nvd"]["excluded_claims"] == 0
        assert rows["nvd"]["stored_claims"] == 1
        assert rows["nvd"]["selected_claims"] == 1
        assert rows["ubuntu_oval_cve_resolute"]["excluded_claims"] == 0
        assert _outbox(engine) == []
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# F5: in-range nginx + excluded openssl -> affected, exclusion recorded
# ---------------------------------------------------------------------------


def test_affected_stands_with_recorded_exclusion(tmp_path):
    database = tmp_path / "f5.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90005"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:5",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=2,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx", "openssl"],
            )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.status == "affected"
        assert result.guard_applied is False
        assert result.excluded_claims == 1
        assert len(_outbox(engine)) == 1
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# F6: unfixed-only Claims -> unknown (unfixed stay UNKNOWN)
# ---------------------------------------------------------------------------


def test_unfixed_only_claims_stay_unknown(tmp_path):
    database = tmp_path / "f6.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90006"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:6",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_unfixed_ubuntu_claim(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
            )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.status == "unknown"
        assert result.guard_applied is False
        assert _outbox(engine) == []
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# F7: separate-source packages (njs) are product-filtered -> no_current_claims
# ---------------------------------------------------------------------------


def test_separate_source_packages_produce_no_current_claims(tmp_path):
    database = tmp_path / "f7.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90007"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:7",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=2,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["njs", "libnginx-mod-http-js"],
            )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.status == "unknown"
        assert result.reason_code == "no_current_claims"
        assert result.excluded_claims == 2
        assert result.guard_applied is False
        assert _outbox(engine) == []

        trace = _assessments(engine)[0]["decision_trace"]
        ubuntu_rows = [
            row
            for row in trace["scope"]["records"]
            if row["source_code"] == "ubuntu_oval_cve_resolute"
        ]
        assert ubuntu_rows[0]["selected_claims"] == 0
        assert ubuntu_rows[0]["excluded_claims"] == 2
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# F8: absent nginx + excluded sibling -> unknown (guard), not not_affected
# ---------------------------------------------------------------------------


def test_absent_nginx_with_exclusions_stays_unknown(tmp_path):
    database = tmp_path / "f8.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90008"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:8",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=2,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx", "openssl"],
            )
        _set_inventory(engine, nginx_presence="absent")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.status == "unknown"
        assert result.reason_code == "product_scope_excluded_claims"
        assert result.guard_applied is True
        assert result.excluded_claims == 1
        assert _outbox(engine) == []
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# F9: non-Ubuntu inventory -> skip with explicit reason, nothing persisted
# ---------------------------------------------------------------------------


def test_unsupported_inventory_distribution_skips(tmp_path):
    database = tmp_path / "f9.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90009"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:9",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx"],
            )
        _set_inventory(engine, os_name="Debian", os_version="13")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.skipped is True
        assert result.skip_reason == "inventory_distribution_not_supported"
        assert result.status is None
        assert result.persisted is False
        assert _assessments(engine) == []
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# F10: rerun gate — unchanged fingerprint skips; changed input supersedes
# ---------------------------------------------------------------------------


def test_rerun_skips_unchanged_and_supersedes_on_change(tmp_path):
    database = tmp_path / "f10.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90010"
            )
            record_id, revision_id, _, source_id, run_id = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:10",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx"],
            )
        _set_inventory(engine, nginx_version="1.2.3")

        first = _run(database, vulnerability_id=vulnerability_id)
        assert first.status == "affected"
        assert first.persisted is True

        second = _run(database, vulnerability_id=vulnerability_id)
        assert second.skipped is True
        assert second.skip_reason == "unchanged_input_fingerprint"
        assert second.persisted is False
        assert second.assessment_id == first.assessment_id
        assert len(_assessments(engine)) == 1
        assert len(_outbox(engine)) == 1

        # Sealed Inventory components are immutable, so the "input changed"
        # path comes from the source side: a new revision of the same record
        # narrows the affected range. The materializer auto-selects the max
        # revision_number, so the second run re-evaluates against revision 2.
        with engine.begin() as connection:
            revision_id_2 = _seed_revision(
                connection,
                record_id=record_id,
                source_id=source_id,
                run_id=run_id,
                revision_number=2,
            )
            # The correlation stage persists one evidence row per revision.
            connection.execute(
                insert(VulnerabilitySourceRecord.__table__)
                .values(
                    vulnerability_id=vulnerability_id,
                    source_record_id=record_id,
                    source_record_revision_id=revision_id_2,
                    vulnerability_identifier_id=identifier_id,
                    created_at=NOW,
                )
            )
            extraction_id_2 = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id_2,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id_2,
                extraction_id=extraction_id_2,
                products=["nginx"],
                upper_version="1.1.0",
            )

        third = _run(database, vulnerability_id=vulnerability_id)
        assert third.persisted is True
        assert third.status == "not_affected"
        assessments = _assessments(engine)
        assert len(assessments) == 2
        assert assessments[1]["supersedes_assessment_id"] == assessments[0]["id"]
        assert assessments[0]["input_fingerprint"] != assessments[1]["input_fingerprint"]
        # not_affected is not notifiable; the earlier affected row stays the only one.
        assert len(_outbox(engine)) == 1
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# F11: no Ubuntu records (source never synced) -> explicit unknown, no crash
# ---------------------------------------------------------------------------


def test_vulnerability_without_ubuntu_records_is_unknown(tmp_path):
    database = tmp_path / "f11.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90011"
            )
            nvd_record, nvd_revision, *_ = _seed_record(
                connection,
                source_code="nvd",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="CVE-2026-90011",
            )
            nvd_extraction = _seed_extraction(
                connection,
                record_id=nvd_record,
                revision_id=nvd_revision,
                extractor_code=NVD_EXTRACTOR,
                claims_count=1,
            )
            _seed_nvd_claim(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=nvd_record,
                revision_id=nvd_revision,
                extraction_id=nvd_extraction,
            )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.skipped is False
        assert result.status == "unknown"
        assert result.reason_code == "component_unknown"
        assert result.excluded_claims == 0
        # The NVD Claim is selected but contextual: it cannot cast a verdict
        # vote, so the product stays UNKNOWN for insufficient applicability.
        (product_result,) = result.aggregation.product_results
        assert product_result.status.value == "UNKNOWN"
        assert "insufficient_applicability_evidence" in product_result.reason_codes
        assert _outbox(engine) == []
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# N: NVD Claims as CONTEXTUAL_EVIDENCE (policy v3)
# ---------------------------------------------------------------------------


def _seed_mixed_records(connection, *, cve_id, nvd_claims):
    """Seed one Ubuntu and one NVD record for the same Vulnerability.

    ``nvd_claims`` is a sequence of keyword overrides passed to
    ``_seed_nvd_claim``; each gets a distinct source locator.
    """
    vulnerability_id, identifier_id = _seed_vulnerability(
        connection, cve_id=cve_id
    )
    ubuntu_record, ubuntu_revision, *_ = _seed_record(
        connection,
        source_code="ubuntu_oval_cve_resolute",
        vulnerability_id=vulnerability_id,
        identifier_id=identifier_id,
        external_id="oval:com.ubuntu.resolute:def:{}".format(cve_id),
    )
    ubuntu_extraction = _seed_extraction(
        connection,
        record_id=ubuntu_record,
        revision_id=ubuntu_revision,
        extractor_code=UBUNTU_EXTRACTOR,
        claims_count=1,
    )
    _seed_ubuntu_claims(
        connection,
        vulnerability_id=vulnerability_id,
        record_id=ubuntu_record,
        revision_id=ubuntu_revision,
        extraction_id=ubuntu_extraction,
        products=["nginx"],
    )
    nvd_record, nvd_revision, *_ = _seed_record(
        connection,
        source_code="nvd",
        vulnerability_id=vulnerability_id,
        identifier_id=identifier_id,
        external_id=cve_id,
    )
    nvd_extraction = _seed_extraction(
        connection,
        record_id=nvd_record,
        revision_id=nvd_revision,
        extractor_code=NVD_EXTRACTOR,
        claims_count=len(nvd_claims),
    )
    for index, overrides in enumerate(nvd_claims):
        _seed_nvd_claim(
            connection,
            vulnerability_id=vulnerability_id,
            record_id=nvd_record,
            revision_id=nvd_revision,
            extraction_id=nvd_extraction,
            source_locator="/configurations/0/nodes/{}/cpeMatch/0".format(index),
            configuration_context={"configuration_index": index},
            **overrides,
        )
    return vulnerability_id


def _trace_claims_by_role(trace):
    roles = {}
    for claim in trace["aggregation"]["claims"]:
        roles.setdefault(claim["semantic_role"], []).append(claim)
    return roles


def test_ubuntu_affected_with_nvd_contextual_claim_stays_affected(tmp_path):
    """N1: an in-range NVD Claim never changes an Ubuntu AFFECTED verdict."""
    database = tmp_path / "n1.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_mixed_records(
                connection,
                cve_id="CVE-2026-91001",
                nvd_claims=[{}],
            )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.status == "affected"
        assert result.reason_code == "component_affected"
        assert result.excluded_claims == 0
        assert result.guard_applied is False

        messages = _outbox(engine)
        assert len(messages) == 1
        assert messages[0]["event_key"].startswith("assessment-notification:v2:")

        trace = _assessments(engine)[0]["decision_trace"]
        roles = _trace_claims_by_role(trace)
        (nvd_claim,) = roles["contextual_evidence"]
        assert nvd_claim["outcome"] == "unknown"
        assert nvd_claim["reason_code"] == (
            "contextual_evidence_not_applicability_vote"
        )
        (ubuntu_claim,) = roles["product_version_applicability_assertion"]
        assert ubuntu_claim["outcome"] == "affected"
    finally:
        engine.dispose()


def test_nvd_contextual_claim_cannot_override_ubuntu_negative(tmp_path):
    """N2: a would-be affected NVD Claim does not turn NOT_AFFECTED positive."""
    database = tmp_path / "n2.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_mixed_records(
                connection,
                cve_id="CVE-2026-91002",
                nvd_claims=[{"upper_version": "9.9.9"}],
            )
        # Beyond the exclusive Ubuntu upper bound 1.2.4, inside the NVD bound.
        _set_inventory(engine, nginx_version="1.2.5")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.status == "not_affected"
        assert result.reason_code == "all_components_not_affected"
        assert result.excluded_claims == 0
        assert result.guard_applied is False
        assert _outbox(engine) == []

        trace = _assessments(engine)[0]["decision_trace"]
        assert trace["aggregation"]["components"][0]["status"] == "NOT_AFFECTED"
        (nvd_claim,) = _trace_claims_by_role(trace)["contextual_evidence"]
        assert nvd_claim["outcome"] == "unknown"
    finally:
        engine.dispose()


def test_nvd_claim_outside_the_product_scope_is_not_selected(tmp_path):
    """N3: product scope keeps NVD evidence bounded to the tracked product."""
    database = tmp_path / "n3.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_mixed_records(
                connection,
                cve_id="CVE-2026-91003",
                nvd_claims=[
                    {"product": "http_server", "vendor": "apache"},
                    {},
                ],
            )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.status == "affected"

        trace = _assessments(engine)[0]["decision_trace"]
        rows = {row["source_code"]: row for row in trace["scope"]["records"]}
        assert rows["nvd"]["stored_claims"] == 2
        assert rows["nvd"]["selected_claims"] == 1
        assert rows["nvd"]["excluded_claims"] == 0
        assert len(_trace_claims_by_role(trace)["contextual_evidence"]) == 1
    finally:
        engine.dispose()


def test_malformed_nvd_claim_does_not_add_a_failure_mode(tmp_path):
    """N4: deferred tree evaluation tolerates an incomplete NVD Claim."""
    database = tmp_path / "n4.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_mixed_records(
                connection,
                cve_id="CVE-2026-91004",
                nvd_claims=[
                    {
                        "parser_status": "incomplete",
                        "upper_version": None,
                        "upper_inclusive": None,
                    }
                ],
            )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.status == "affected"
        assert result.persisted is True

        (nvd_claim,) = _trace_claims_by_role(
            _assessments(engine)[0]["decision_trace"]
        )["contextual_evidence"]
        assert nvd_claim["outcome"] == "unknown"
        assert nvd_claim["decision_basis"] == "insufficient_evidence"
    finally:
        engine.dispose()


def test_nvd_only_claim_is_component_unknown_with_explicit_reason(tmp_path):
    """N5: contextual evidence alone is insufficient applicability evidence."""
    database = tmp_path / "n5.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-91005"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="nvd",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="CVE-2026-91005",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=NVD_EXTRACTOR,
                claims_count=1,
            )
            _seed_nvd_claim(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
            )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        assert result.status == "unknown"
        assert result.reason_code == "component_unknown"
        assert result.aggregation.reason_codes == (
            "component_unknown",
        )
        (product_result,) = result.aggregation.product_results
        assert product_result.reason_codes == (
            "insufficient_applicability_evidence",
        )
        assert _outbox(engine) == []
    finally:
        engine.dispose()


def test_adding_an_nvd_claim_supersedes_the_previous_assessment(tmp_path):
    """N6: selected NVD Claims are fingerprinted inputs (bounded replay)."""
    database = tmp_path / "n6.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-91006"
            )
            ubuntu_record, ubuntu_revision, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:6",
            )
            ubuntu_extraction = _seed_extraction(
                connection,
                record_id=ubuntu_record,
                revision_id=ubuntu_revision,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=ubuntu_record,
                revision_id=ubuntu_revision,
                extraction_id=ubuntu_extraction,
                products=["nginx"],
            )
        _set_inventory(engine, nginx_version="1.2.3")

        first = _run(database, vulnerability_id=vulnerability_id)
        assert first.status == "affected"
        first_assessment = _assessments(engine)[0]

        with engine.begin() as connection:
            nvd_record, nvd_revision, *_ = _seed_record(
                connection,
                source_code="nvd",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="CVE-2026-91006",
            )
            nvd_extraction = _seed_extraction(
                connection,
                record_id=nvd_record,
                revision_id=nvd_revision,
                extractor_code=NVD_EXTRACTOR,
                claims_count=1,
            )
            _seed_nvd_claim(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=nvd_record,
                revision_id=nvd_revision,
                extraction_id=nvd_extraction,
            )

        second = _run(database, vulnerability_id=vulnerability_id)
        assert second.status == "affected"
        assert second.skipped is False
        assessments = _assessments(engine)
        assert len(assessments) == 2
        assert assessments[1]["supersedes_assessment_id"] == first_assessment["id"]
        assert assessments[1]["input_fingerprint"] != first_assessment["input_fingerprint"]
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Selection alias: NVD raw f5:nginx_open_source enters as contextual evidence
# ---------------------------------------------------------------------------

EXCLUDED_F5_PRODUCTS = (
    "nginx_plus",
    "nginx_ingress_controller",
    "nginx_gateway_fabric",
    "nginx_instance_manager",
    "nginx_modsecurity_waf",
)


def _assessment_inputs(engine, assessment_id):
    with engine.connect() as connection:
        return connection.execute(
            select(
                AssessmentInput.id,
                AssessmentInput.input_type,
                AssessmentInput.affected_product_claim_id,
            )
            .where(AssessmentInput.assessment_id == assessment_id)
            .order_by(AssessmentInput.id)
        ).mappings().all()


def test_nvd_selection_alias_admits_only_the_exact_f5_raw_pair(tmp_path):
    """N7: the alias admits f5:nginx_open_source only; other F5 products stay out."""
    database = tmp_path / "n7.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-91007"
            )
            ubuntu_record, ubuntu_revision, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:7",
            )
            ubuntu_extraction = _seed_extraction(
                connection,
                record_id=ubuntu_record,
                revision_id=ubuntu_revision,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=ubuntu_record,
                revision_id=ubuntu_revision,
                extraction_id=ubuntu_extraction,
                products=["nginx"],
            )
            nvd_record, nvd_revision, *_ = _seed_record(
                connection,
                source_code="nvd",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="CVE-2026-91007",
            )
            nvd_claims = [{"vendor": "f5", "product": "nginx_open_source"}] + [
                {"vendor": "f5", "product": product}
                for product in EXCLUDED_F5_PRODUCTS
            ]
            nvd_extraction = _seed_extraction(
                connection,
                record_id=nvd_record,
                revision_id=nvd_revision,
                extractor_code=NVD_EXTRACTOR,
                claims_count=len(nvd_claims),
            )
            claim_ids = []
            for index, overrides in enumerate(nvd_claims):
                claim_ids.append(
                    _seed_nvd_claim(
                        connection,
                        vulnerability_id=vulnerability_id,
                        record_id=nvd_record,
                        revision_id=nvd_revision,
                        extraction_id=nvd_extraction,
                        source_locator="/configurations/0/nodes/{}/cpeMatch/0".format(index),
                        configuration_context={"configuration_index": index},
                        **overrides,
                    )
                )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        # The Ubuntu assertion still decides the verdict; the aliased NVD
        # Claim is contextual evidence and never changes it.
        assert result.status == "affected"
        assert result.reason_code == "component_affected"

        assessments = _assessments(engine)
        assert len(assessments) == 1
        stored = assessments[0]
        trace = stored["decision_trace"]
        assert stored["policy_version"] == "assessment-production-v3"
        assert trace["scope"]["selection_alias_ruleset_version"] == (
            "selection-aliases-nvd-v1"
        )
        assert tuple(trace["scope"]["selection_alias_rule_ids"]) == (
            "nvd-f5-nginx-open-source",
        )
        rows = {row["source_code"]: row for row in trace["scope"]["records"]}
        assert rows["nvd"]["stored_claims"] == 6
        assert rows["nvd"]["selected_claims"] == 1
        assert rows["nvd"]["excluded_claims"] == 0

        # Only the aliased Claim became contextual evidence.
        (nvd_claim,) = _trace_claims_by_role(trace)["contextual_evidence"]
        assert nvd_claim["claim_id"] == claim_ids[0]
        assert nvd_claim["outcome"] == "unknown"

        # The aliased Claim entered assessment_input; no excluded F5 variant did.
        inputs = _assessment_inputs(engine, stored["id"])
        claim_inputs = {
            row["affected_product_claim_id"]
            for row in inputs
            if row["input_type"] == "affected_product_claim"
        }
        assert claim_ids[0] in claim_inputs
        for excluded_id in claim_ids[1:]:
            assert excluded_id not in claim_inputs

        # Raw Claim fields are preserved end to end: the stored row is unchanged.
        with engine.connect() as connection:
            raw = connection.execute(
                select(
                    AffectedProductClaim.vendor,
                    AffectedProductClaim.product,
                    AffectedProductClaim.cpe_2_3,
                ).where(AffectedProductClaim.id == claim_ids[0])
            ).one()
        assert raw.vendor == "f5"
        assert raw.product == "nginx_open_source"
    finally:
        engine.dispose()


def test_nvd_alias_claim_enters_assessment_as_contextual_evidence(tmp_path):
    """N8: an NVD-only vulnerability admits the aliased Claim, verdict stays unknown."""
    database = tmp_path / "n8.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-91008"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="nvd",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="CVE-2026-91008",
            )
            nvd_claims = [{"vendor": "f5", "product": "nginx_open_source"}] + [
                {"vendor": "f5", "product": product}
                for product in EXCLUDED_F5_PRODUCTS
            ]
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=NVD_EXTRACTOR,
                claims_count=len(nvd_claims),
            )
            claim_ids = []
            for index, overrides in enumerate(nvd_claims):
                claim_ids.append(
                    _seed_nvd_claim(
                        connection,
                        vulnerability_id=vulnerability_id,
                        record_id=record_id,
                        revision_id=revision_id,
                        extraction_id=extraction_id,
                        source_locator="/configurations/0/nodes/{}/cpeMatch/0".format(index),
                        configuration_context={"configuration_index": index},
                        **overrides,
                    )
                )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, vulnerability_id=vulnerability_id)
        # Contextual evidence alone is insufficient applicability evidence.
        assert result.status == "unknown"
        assert result.reason_code == "component_unknown"

        stored = _assessments(engine)[0]
        trace = stored["decision_trace"]
        rows = {row["source_code"]: row for row in trace["scope"]["records"]}
        assert rows["nvd"]["stored_claims"] == 6
        assert rows["nvd"]["selected_claims"] == 1
        (nvd_claim,) = _trace_claims_by_role(trace)["contextual_evidence"]
        assert nvd_claim["claim_id"] == claim_ids[0]
        assert nvd_claim["outcome"] == "unknown"

        inputs = _assessment_inputs(engine, stored["id"])
        claim_inputs = {
            row["affected_product_claim_id"]
            for row in inputs
            if row["input_type"] == "affected_product_claim"
        }
        assert claim_inputs == {claim_ids[0]}
        assert _outbox(engine) == []
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Target validation and CVE targeting
# ---------------------------------------------------------------------------


def test_target_requires_exactly_one_identifier(tmp_path):
    database = tmp_path / "target.sqlite3"
    _upgrade(database)
    with pytest.raises(ValueError, match="exactly one"):
        _run(database)
    with pytest.raises(ValueError, match="exactly one"):
        _run(database, vulnerability_id=1, cve_id="CVE-2026-90012")
    with pytest.raises(ValueError, match="positive integer"):
        _run(database, vulnerability_id=0)


def test_unknown_cve_and_vulnerability_fail_clearly(tmp_path):
    database = tmp_path / "unknown.sqlite3"
    _upgrade(database)
    with pytest.raises(application.UbuntuAssessmentError, match="No vulnerability"):
        _run(database, cve_id="CVE-2026-00000")
    with pytest.raises(application.UbuntuAssessmentError, match="does not exist"):
        _run(database, vulnerability_id=999999)


def test_cve_target_assesses_the_correlated_vulnerability(tmp_path):
    database = tmp_path / "cve.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90013"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:13",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx"],
            )
        _set_inventory(engine, nginx_version="1.2.3")

        result = _run(database, cve_id="CVE-2026-90013")
        assert result.vulnerability_id == vulnerability_id
        assert result.cve_id == "CVE-2026-90013"
        assert result.status == "affected"
        assert result.persisted is True
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# G: CLI assess command
# ---------------------------------------------------------------------------


def _cli_assess_database(tmp_path):
    database = tmp_path / "cli.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id, identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-90014"
            )
            record_id, revision_id, *_ = _seed_record(
                connection,
                source_code="ubuntu_oval_cve_resolute",
                vulnerability_id=vulnerability_id,
                identifier_id=identifier_id,
                external_id="oval:com.ubuntu.resolute:def:14",
            )
            extraction_id = _seed_extraction(
                connection,
                record_id=record_id,
                revision_id=revision_id,
                extractor_code=UBUNTU_EXTRACTOR,
                claims_count=1,
            )
            _seed_ubuntu_claims(
                connection,
                vulnerability_id=vulnerability_id,
                record_id=record_id,
                revision_id=revision_id,
                extraction_id=extraction_id,
                products=["nginx"],
            )
        _set_inventory(engine, nginx_version="1.2.3")
    finally:
        engine.dispose()
    return database, vulnerability_id


def test_cli_assess_by_cve_prints_status(tmp_path, monkeypatch, capsys):
    database, vulnerability_id = _cli_assess_database(tmp_path)
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(database))
    exit_code = main(["assess", "--cve-id", "CVE-2026-90014"])
    assert exit_code == 0
    output = capsys.readouterr().out
    assert "Status: affected" in output
    assert "CVE: CVE-2026-90014" in output


def test_cli_assess_by_vulnerability_id(tmp_path, monkeypatch, capsys):
    database, vulnerability_id = _cli_assess_database(tmp_path)
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(database))
    exit_code = main(["assess", "--vulnerability-id", str(vulnerability_id)])
    assert exit_code == 0
    assert "Status: affected" in capsys.readouterr().out


def test_cli_assess_rejects_mutually_exclusive_targets(tmp_path, monkeypatch):
    database, _ = _cli_assess_database(tmp_path)
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(database))
    with pytest.raises(SystemExit) as error:
        main(["assess", "--vulnerability-id", "1", "--cve-id", "CVE-2026-90014"])
    assert error.value.code == 2
    with pytest.raises(SystemExit) as error:
        main(["assess"])
    assert error.value.code == 2


def test_cli_assess_unknown_cve_returns_error(tmp_path, monkeypatch, capsys):
    database, _ = _cli_assess_database(tmp_path)
    monkeypatch.setenv("SECURITY_AGENT_DATABASE_PATH", str(database))
    exit_code = main(["assess", "--cve-id", "CVE-2026-00000"])
    assert exit_code == 1
    assert "cannot run" in capsys.readouterr().err


def test_cli_assess_missing_database_returns_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(
        "SECURITY_AGENT_DATABASE_PATH", str(tmp_path / "missing.sqlite3")
    )
    exit_code = main(["assess", "--cve-id", "CVE-2026-90014"])
    assert exit_code == 2
    assert "database file was not found" in capsys.readouterr().err