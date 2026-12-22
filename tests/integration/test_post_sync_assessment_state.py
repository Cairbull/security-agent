"""Stage 1 non-skip guarantee for the post-sync Ubuntu Assessment phase.

Migration 0019 adds state versions and receipts but must not change
evaluation behavior: every candidate still receives a full Assessment (one
receipt per Assessment), and the pre-existing fingerprint skip gate on reruns
is untouched. These tests run the real phase against temporary databases with
a small synthetic Ubuntu dataset.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import text

from security_agent import application
from security_agent.db import create_sqlite_engine
from security_agent.sync.session_state import (
    SESSION_FORMAT_VERSION,
    ActiveSyncSession,
)
from test_ubuntu_assessment_runner import (
    NOW,
    UBUNTU_EXTRACTOR,
    _assessments,
    _seed_extraction,
    _seed_record,
    _seed_ubuntu_claims,
    _seed_vulnerability,
    _set_inventory,
    _upgrade,
)


SOURCE_CODE = "ubuntu_oval_cve_resolute"
# Earlier than the seeded correlations (NOW) so session derivation is stable.
SESSION_CREATED = datetime(2026, 2, 3, 3, 5, 6, tzinfo=timezone.utc)


def _session(session_id="state-session-1"):
    window_start = SESSION_CREATED - timedelta(hours=2)
    target_watermark = SESSION_CREATED + timedelta(hours=1)
    return ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id=session_id,
        mode="incremental",
        phase="incremental",
        window_index=0,
        window_start=window_start,
        window_end=target_watermark,
        created_at=SESSION_CREATED,
        incremental_start=window_start,
        target_watermark=target_watermark,
        incremental_overlap_days=1,
    )


def _seed_ubuntu_vulnerability(connection, *, cve_id, external_id):
    vulnerability_id, identifier_id = _seed_vulnerability(connection, cve_id=cve_id)
    record_id, revision_id, *_ = _seed_record(
        connection,
        source_code=SOURCE_CODE,
        vulnerability_id=vulnerability_id,
        identifier_id=identifier_id,
        external_id=external_id,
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
    return vulnerability_id


def _receipt_rows(engine):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT id, assessment_id, vulnerability_id, inventory_snapshot_id, "
                "schema_version, semantics_digest, manifest_json, manifest_digest "
                "FROM assessment_state_receipt ORDER BY id"
            )
        ).mappings().all()


def _run_phase(engine, vulnerability_ids):
    # Shadow-mode tests explicitly disable the prefilter.
    return application._run_post_sync_ubuntu_assessment(
        engine,
        source_code=SOURCE_CODE,
        session=_session(),
        terminal_vulnerability_ids=tuple(vulnerability_ids),
        prefilter_enabled=False,
    )


def test_every_candidate_receives_a_full_assessment_and_one_receipt(tmp_path):
    database = tmp_path / "state-noskip-first.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_ids = [
                _seed_ubuntu_vulnerability(
                    connection, cve_id="CVE-2026-92001", external_id="oval:1"
                ),
                _seed_ubuntu_vulnerability(
                    connection, cve_id="CVE-2026-92002", external_id="oval:2"
                ),
                _seed_ubuntu_vulnerability(
                    connection, cve_id="CVE-2026-92003", external_id="oval:3"
                ),
            ]
        # nginx 1.2.5 with the seeded in-scope claim: every candidate must
        # evaluate to a concrete verdict, never be skipped by Stage 1.
        _set_inventory(engine, nginx_version="1.2.5")

        summary = _run_phase(engine, vulnerability_ids)

        assert summary.status == "completed"
        assert summary.considered_vulnerabilities == 3
        assert summary.persisted_assessments == 3
        assert summary.unchanged_assessments == 0
        assert summary.skipped_assessments == 0
        assert summary.failed_assessments == 0

        assessments = _assessments(engine)
        assert len(assessments) == 3
        assert {row["status"] for row in assessments} == {"not_affected"}

        receipts = _receipt_rows(engine)
        assert len(receipts) == 3
        # One-to-one receipt/Assessment contract with matching scope.
        assert {row["assessment_id"] for row in receipts} == {
            row["id"] for row in assessments
        }
        for receipt in receipts:
            assert receipt["schema_version"] == "assessment-state-v1"
            assert len(receipt["semantics_digest"]) == 64
            assert len(receipt["manifest_digest"]) == 64
            assert receipt["inventory_snapshot_id"] == summary.inventory_snapshot_id
            assert receipt["vulnerability_id"] in vulnerability_ids
    finally:
        engine.dispose()


def test_rerun_keeps_the_existing_fingerprint_gate_and_receipt_count(tmp_path):
    database = tmp_path / "state-noskip-rerun.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_ids = [
                _seed_ubuntu_vulnerability(
                    connection, cve_id="CVE-2026-92011", external_id="oval:11"
                ),
                _seed_ubuntu_vulnerability(
                    connection, cve_id="CVE-2026-92012", external_id="oval:12"
                ),
            ]
        _set_inventory(engine, nginx_version="1.2.5")

        first = _run_phase(engine, vulnerability_ids)
        assert first.persisted_assessments == 2
        assert len(_receipt_rows(engine)) == 2

        # Unchanged inputs: the pre-existing fingerprint gate still makes the
        # second pass a no-op; Stage 1 adds no new skipping and no new writes.
        second = _run_phase(engine, vulnerability_ids)
        assert second.persisted_assessments == 0
        assert second.unchanged_assessments == 2
        assert second.skipped_assessments == 0
        assert len(_assessments(engine)) == 2
        assert len(_receipt_rows(engine)) == 2
    finally:
        engine.dispose()