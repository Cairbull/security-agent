"""Integration tests for the full-runner reuse and receipt-renewal gate.

The gate applies to every full-runner invocation (post-sync and manual
``assess``), regardless of the prefilter flag. Reuse requires a valid receipt
with the current semantics identity, unchanged dependency state, a valid
stored result and a matching fresh draft. A missing, stale or invalid receipt
persists a successor with a new receipt even when the fingerprint and the
decision content match; historical receipts are never modified.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from security_agent import application
from security_agent.assessment.semantics_identity import get_semantics_identity
from security_agent.config import Settings
from security_agent.db import create_sqlite_engine
from security_agent.sync.session_state import (
    SESSION_FORMAT_VERSION,
    ActiveSyncSession,
)
from test_post_sync_assessment_state import _receipt_rows, _seed_ubuntu_vulnerability
from test_ubuntu_assessment_runner import (
    _assessments,
    _outbox,
    _set_inventory,
    _upgrade,
)


SESSION_CREATED = datetime(2026, 2, 3, 3, 5, 6, tzinfo=timezone.utc)


def _settings(database_path):
    return Settings(database_path=database_path, log_level="INFO")


def _session(session_id="gate-session-1"):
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


def _run_phase(engine, vulnerability_ids):
    return application._run_post_sync_ubuntu_assessment(
        engine,
        source_code="ubuntu_oval_cve_resolute",
        session=_session(),
        terminal_vulnerability_ids=tuple(vulnerability_ids),
        prefilter_enabled=False,
    )


def _setup(tmp_path, name):
    database = tmp_path / name
    _upgrade(database)
    engine = create_sqlite_engine(database)
    with engine.begin() as connection:
        vulnerability_id = _seed_ubuntu_vulnerability(
            connection, cve_id="CVE-2026-93300", external_id="oval:93300"
        )
    _set_inventory(engine, nginx_version="1.2.3")
    return database, engine, vulnerability_id


def _assess(database, vulnerability_id):
    return application.run_ubuntu_assessment(
        _settings(database), vulnerability_id=vulnerability_id
    )


def test_valid_receipt_and_matching_draft_reuses(tmp_path):
    database, engine, vulnerability_id = _setup(tmp_path, "gate-reuse.sqlite3")
    try:
        first = _assess(database, vulnerability_id)
        assert first.persisted is True

        second = _assess(database, vulnerability_id)
        assert second.skipped is True
        assert second.skip_reason == "unchanged_input_fingerprint"
        assert second.assessment_id == first.assessment_id
        assert len(_assessments(engine)) == 1
        assert len(_receipt_rows(engine)) == 1
    finally:
        engine.dispose()


def test_stale_semantics_with_equal_fingerprint_persists_successor(tmp_path):
    database, engine, vulnerability_id = _setup(tmp_path, "gate-stale.sqlite3")
    try:
        first = _assess(database, vulnerability_id)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_update"
            )
            connection.execute(
                text(
                    "UPDATE assessment_state_receipt SET semantics_digest = :digest"
                ),
                {"digest": "b" * 64},
            )
        # Capture the corrupted receipt: the refresh must never modify it.
        old_receipt = dict(_receipt_rows(engine)[0])

        second = _assess(database, vulnerability_id)
        # Decision A: a stale receipt never authorizes reuse, even when the
        # fingerprint and the decision content match.
        assert second.persisted is True
        assessments = _assessments(engine)
        assert len(assessments) == 2
        assert assessments[1]["supersedes_assessment_id"] == assessments[0]["id"]

        receipts = _receipt_rows(engine)
        assert len(receipts) == 2
        assert dict(receipts[0]) == old_receipt
        assert receipts[1]["semantics_digest"] == get_semantics_identity()

        # A subsequent unchanged run reuses the fresh chain head.
        third = _assess(database, vulnerability_id)
        assert third.skipped is True
        assert third.skip_reason == "unchanged_input_fingerprint"
        assert len(_assessments(engine)) == 2
    finally:
        engine.dispose()


def test_missing_receipt_with_equal_fingerprint_persists_successor(tmp_path):
    database, engine, vulnerability_id = _setup(tmp_path, "gate-missing.sqlite3")
    try:
        first = _assess(database, vulnerability_id)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_delete"
            )
            connection.execute(text("DELETE FROM assessment_state_receipt"))

        second = _assess(database, vulnerability_id)
        assert second.persisted is True
        assessments = _assessments(engine)
        assert len(assessments) == 2
        assert assessments[1]["supersedes_assessment_id"] == assessments[0]["id"]
        assert len(_receipt_rows(engine)) == 1
    finally:
        engine.dispose()


def test_invalid_receipt_with_equal_fingerprint_persists_successor(tmp_path):
    database, engine, vulnerability_id = _setup(tmp_path, "gate-invalid.sqlite3")
    try:
        _assess(database, vulnerability_id)

        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_update"
            )
            connection.execute(
                text(
                    "UPDATE assessment_state_receipt SET manifest_json = :manifest"
                ),
                {"manifest": "{not json"},
            )

        result = _assess(database, vulnerability_id)
        assert result.persisted is True
        assert len(_assessments(engine)) == 2
    finally:
        engine.dispose()


def test_invalid_stored_result_integrity_persists_successor(tmp_path):
    database, engine, vulnerability_id = _setup(tmp_path, "gate-bad-result.sqlite3")
    try:
        _assess(database, vulnerability_id)

        # Corrupt the persisted verdict pair beyond the legal vocabulary.
        with engine.begin() as connection:
            connection.exec_driver_sql("DROP TRIGGER assessment_no_update")
            connection.execute(
                text("UPDATE assessment SET reason_code = 'not_a_real_reason'")
            )

        result = _assess(database, vulnerability_id)
        assert result.persisted is True
        assessments = _assessments(engine)
        assert len(assessments) == 2
        assert assessments[1]["supersedes_assessment_id"] == assessments[0]["id"]
    finally:
        engine.dispose()


def test_changed_inputs_persist_successor_in_the_same_scope(tmp_path):
    database, engine, vulnerability_id = _setup(tmp_path, "gate-changed.sqlite3")
    try:
        first = _assess(database, vulnerability_id)
        assert first.status == "affected"

        # Narrow the vulnerable range below the installed nginx version: the
        # fresh draft is not_affected while the scope stays the same, so the
        # successor must extend the existing chain. Claims are immutable in
        # production; this disposable database drops the guard to construct
        # the changed-input state.
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER affected_product_claim_no_update"
            )
            connection.execute(
                text(
                    "UPDATE affected_product_claim SET upper_version = '1.2.2'"
                )
            )

        second = _assess(database, vulnerability_id)
        assert second.persisted is True
        assert second.status == "not_affected"
        assessments = _assessments(engine)
        assert len(assessments) == 2
        assert assessments[1]["supersedes_assessment_id"] == assessments[0]["id"]
        assert len(_receipt_rows(engine)) == 2
    finally:
        engine.dispose()


def test_manual_refresh_with_prefilter_disabled_still_applies_gate(tmp_path):
    # The gate is flag-independent: these tests explicitly disable the
    # prefilter so the post-sync seed path always runs a full Assessment.
    database, engine, vulnerability_id = _setup(tmp_path, "gate-manual.sqlite3")
    try:
        first = _run_phase(engine, [vulnerability_id])
        assert first.persisted_assessments == 1

        # Corrupt the receipt so the manual run must refresh it.
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_delete"
            )
            connection.execute(text("DELETE FROM assessment_state_receipt"))

        manual = _assess(database, vulnerability_id)
        assert manual.persisted is True
        assert len(_assessments(engine)) == 2
    finally:
        engine.dispose()


def test_old_receipt_immutable_and_new_receipt_current(tmp_path):
    database, engine, vulnerability_id = _setup(tmp_path, "gate-receipts.sqlite3")
    try:
        _assess(database, vulnerability_id)
        old_receipt = dict(_receipt_rows(engine)[0])

        _bump_state(engine, vulnerability_id)
        _assess(database, vulnerability_id)

        receipts = _receipt_rows(engine)
        assert len(receipts) == 2
        # The old receipt row is byte-identical after the refresh.
        assert dict(receipts[0]) == old_receipt
        # The new receipt is the current one for the new chain head.
        head_id = _assessments(engine)[1]["id"]
        assert receipts[1]["assessment_id"] == head_id
        assert receipts[1]["semantics_digest"] == get_semantics_identity()
    finally:
        engine.dispose()


def _bump_state(engine, vulnerability_id):
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE vulnerability SET updated_at = :now WHERE id = :id"
            ),
            {"now": "2026-02-04T00:00:00.123456Z", "id": vulnerability_id},
        )


def test_subsequent_unchanged_run_is_prefilter_eligible(tmp_path):
    from security_agent.assessment.prefilter import AssessmentPrefilter

    database, engine, vulnerability_id = _setup(tmp_path, "gate-eligible.sqlite3")
    try:
        # Refresh through the gate (stale receipt), then verify the prefilter
        # accepts the fresh chain head on the following evaluation.
        _assess(database, vulnerability_id)
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_update"
            )
            connection.execute(
                text(
                    "UPDATE assessment_state_receipt SET semantics_digest = :digest"
                ),
                {"digest": "b" * 64},
            )
        refreshed = _assess(database, vulnerability_id)
        assert refreshed.persisted is True

        with engine.connect() as connection:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            result = AssessmentPrefilter().evaluate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=refreshed.inventory_snapshot_id,
            )
            connection.rollback()

        assert result.eligible is True
        assert result.chain_head_assessment_id == refreshed.assessment_id
    finally:
        engine.dispose()


__all__ = []