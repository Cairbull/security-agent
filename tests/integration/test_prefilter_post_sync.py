"""Integration tests for the Stage 3 conservative prefilter in the post-sync phase.

The prefilter flag (``SECURITY_AGENT_ASSESSMENT_PREFILTER_ENABLED``) gates the
mechanism: enabled (the production default) replaces the shadow with the
conservative prefilter, which may skip the full Assessment from persisted
state alone; explicitly disabled preserves Stage 2 shadow validation and the
full Assessment for every candidate. Shadow-mode tests pass the flag
explicitly so they do not depend on the production default. These tests run
the real phase against temporary databases with the small synthetic Ubuntu
dataset and prove the two contracts never mix for one candidate.
"""

import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import event, select, text

from security_agent import application
from security_agent.assessment.prefilter import (
    AssessmentPrefilter,
    PrefilterResult,
)
from security_agent.db import create_sqlite_engine
from security_agent.inventory.models import InventorySnapshot, InventorySnapshotSeal
from security_agent.sync.session_state import (
    SESSION_FORMAT_VERSION,
    ActiveSyncSession,
)
from test_assessment_shadow_validation import _insert_assessment
from test_post_sync_assessment_state import (
    SOURCE_CODE,
    _receipt_rows,
    _seed_ubuntu_vulnerability,
)
from test_ubuntu_assessment_runner import (
    _assessments,
    _outbox,
    _set_inventory,
    _upgrade,
)


SESSION_CREATED = datetime(2026, 2, 3, 3, 5, 6, tzinfo=timezone.utc)


def _session(session_id="prefilter-session-1"):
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


def _settings(database_path):
    from security_agent.config import Settings

    return Settings(database_path=database_path, log_level="INFO")


def _run_phase(engine, vulnerability_ids, *, prefilter_enabled=False, **kwargs):
    return application._run_post_sync_ubuntu_assessment(
        engine,
        source_code=SOURCE_CODE,
        session=_session(),
        terminal_vulnerability_ids=tuple(vulnerability_ids),
        prefilter_enabled=prefilter_enabled,
        **kwargs,
    )


def _counts(engine):
    with engine.connect() as connection:
        return {
            "assessment": connection.execute(
                text("SELECT COUNT(*) FROM assessment")
            ).scalar_one(),
            "receipt": connection.execute(
                text("SELECT COUNT(*) FROM assessment_state_receipt")
            ).scalar_one(),
            "outbox": connection.execute(
                text("SELECT COUNT(*) FROM outbox_message")
            ).scalar_one(),
        }


def _setup(tmp_path, name, *, nginx_version="1.2.3"):
    database = tmp_path / name
    _upgrade(database)
    engine = create_sqlite_engine(database)
    with engine.begin() as connection:
        vulnerability_id = _seed_ubuntu_vulnerability(
            connection, cve_id="CVE-2026-93100", external_id="oval:93100"
        )
    _set_inventory(engine, nginx_version=nginx_version)
    return engine, vulnerability_id


def _latest_sealed_snapshot_id(connection):
    return connection.execute(
        select(InventorySnapshot.id)
        .join(
            InventorySnapshotSeal,
            InventorySnapshotSeal.snapshot_id == InventorySnapshot.id,
        )
        .order_by(InventorySnapshot.id.desc())
        .limit(1)
    ).scalar_one()


class _WriteCounter:
    """Count INSERT/UPDATE/DELETE statements executed through an engine.

    Installed as a SQLite DBAPI trace callback on every pooled connection,
    mirroring the benchmark methodology.
    """

    def __init__(self):
        self.writes = 0

    def attach(self, engine):
        counter = self

        def _trace(statement):
            normalized = statement.strip().upper()
            if normalized.startswith(("INSERT", "UPDATE", "DELETE", "REPLACE")):
                counter.writes += 1

        @event.listens_for(engine, "connect")
        def _set_trace_callback(dbapi_connection, _connection_record):
            dbapi_connection.set_trace_callback(_trace)


class _CountingShadowValidator:
    """Wrap the production shadow validator and count its invocations."""

    def __init__(self, inner):
        self._inner = inner
        self.calls = 0

    def validate(self, connection, *, vulnerability_id, inventory_snapshot_id):
        self.calls += 1
        return self._inner.validate(
            connection,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
        )


class _ExplodingPrefilter:
    """A prefilter whose evaluate always raises."""

    def evaluate(self, connection, *, vulnerability_id, inventory_snapshot_id):
        raise RuntimeError("prefilter exploded")


class _AlwaysEligiblePrefilter:
    """A prefilter that always reports eligibility with synthetic stored facts."""

    def evaluate(self, connection, *, vulnerability_id, inventory_snapshot_id):
        return PrefilterResult(
            eligible=True,
            reason=None,
            details=(),
            chain_head_assessment_id=1,
            receipt_id=1,
            receipt_manifest_digest="a" * 64,
            stored_status="affected",
            stored_reason_code="component_affected",
            stored_summary="At least one component is affected.",
            guard_applied=False,
            excluded_claims=0,
        )


class _BrokenRollbackConnection:
    """Delegate to a real connection but make rollback raise."""

    def __init__(self, connection):
        self._connection = connection

    def __enter__(self):
        self._connection.__enter__()
        return self

    def __exit__(self, *args):
        return self._connection.__exit__(*args)

    def rollback(self):
        raise RuntimeError("rollback exploded")

    def __getattr__(self, name):
        return getattr(self._connection, name)


# ---------------------------------------------------------------------------
# Flag explicitly disabled: Stage 2 behavior fully preserved.
# ---------------------------------------------------------------------------


def test_flag_disabled_preserves_full_assessment_and_shadow(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-off.sqlite3")
    try:
        first = _run_phase(engine, [vulnerability_id])
        assert first.status == "completed"
        assert first.persisted_assessments == 1
        assert first.prefilter_skipped_assessments == 0

        second = _run_phase(engine, [vulnerability_id])
        assert second.persisted_assessments == 0
        assert second.unchanged_assessments == 1
        assert second.prefilter_skipped_assessments == 0
        # The counters reconcile under both modes.
        assert (
            second.considered_vulnerabilities
            == second.persisted_assessments
            + second.unchanged_assessments
            + second.skipped_assessments
            + second.prefilter_skipped_assessments
            + second.failed_assessments
        )
    finally:
        engine.dispose()


def test_flag_disabled_runs_shadow_for_every_candidate(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-off-shadow.sqlite3")
    try:
        from security_agent.assessment.shadow_validation import (
            ShadowAssessmentValidator,
        )

        counting = _CountingShadowValidator(ShadowAssessmentValidator())
        _run_phase(engine, [vulnerability_id], shadow_validator=counting)
        assert counting.calls == 1
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Flag enabled: prefilter replaces the shadow and may skip the full path.
# ---------------------------------------------------------------------------


def test_flag_enabled_first_pass_persists_everything(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-on-first.sqlite3")
    try:
        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        assert summary.status == "completed"
        # No Assessment exists yet: the prefilter is ineligible and the full
        # path persists the first Assessment.
        assert summary.persisted_assessments == 1
        assert summary.prefilter_skipped_assessments == 0
        assert summary.failed_assessments == 0
    finally:
        engine.dispose()


def test_flag_enabled_second_pass_skips_without_writes(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-on-skip.sqlite3")
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        before = _counts(engine)

        counter = _WriteCounter()
        counter.attach(engine)
        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        after = _counts(engine)

        assert summary.prefilter_skipped_assessments == 1
        assert summary.persisted_assessments == 0
        assert summary.unchanged_assessments == 0
        assert summary.failed_assessments == 0
        # A successful skip performed zero SQL writes and persisted nothing.
        assert counter.writes == 0
        assert after == before

        assessments = _assessments(engine)
        assert len(assessments) == 1
        assert assessments[0]["supersedes_assessment_id"] is None
        assert len(_receipt_rows(engine)) == 1
        assert len(_outbox(engine)) == 1
    finally:
        engine.dispose()


def test_successful_skip_never_builds_a_draft_or_computes_a_fingerprint(
    tmp_path, monkeypatch
):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-on-no-draft.sqlite3")
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)

        def _explode(*args, **kwargs):
            raise AssertionError(
                "the successful prefilter path must not build a draft or "
                "recompute the fingerprint"
            )

        monkeypatch.setattr(
            application, "build_ubuntu_assessment_draft", _explode
        )
        monkeypatch.setattr(
            application.AssessmentFingerprintService, "compute_for_draft", _explode
        )

        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        assert summary.prefilter_skipped_assessments == 1
        assert summary.persisted_assessments == 0
    finally:
        engine.dispose()


def test_flag_enabled_does_not_run_shadow(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-on-no-shadow.sqlite3")
    try:
        from security_agent.assessment.shadow_validation import (
            ShadowAssessmentValidator,
        )

        counting = _CountingShadowValidator(ShadowAssessmentValidator())
        _run_phase(
            engine,
            [vulnerability_id],
            prefilter_enabled=True,
            shadow_validator=counting,
        )
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        # The shadow never runs for any candidate when the flag is enabled.
        assert counting.calls == 0
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Eligibility fallbacks: every persisted-state defect falls back to the full
# path; the prefilter never turns a defect into a skip.
# ---------------------------------------------------------------------------


def _bump_vulnerability(engine, vulnerability_id):
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE vulnerability SET updated_at = :now WHERE id = :id"
            ),
            {
                "now": "2026-02-04T00:00:00.123456Z",
                "id": vulnerability_id,
            },
        )


def test_changed_dependency_state_falls_back_to_full_assessment(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-changed.sqlite3")
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        old_receipt = dict(_receipt_rows(engine)[0])

        # The state-version trigger bumps the Vulnerability owner version.
        _bump_vulnerability(engine, vulnerability_id)

        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        assert summary.prefilter_skipped_assessments == 0
        # The stale receipt cannot authorize a skip; the full runner persists
        # a successor even though the fingerprint is unchanged.
        assert summary.persisted_assessments == 1
        assert summary.unchanged_assessments == 0

        assessments = _assessments(engine)
        assert len(assessments) == 2
        assert assessments[1]["supersedes_assessment_id"] == assessments[0]["id"]

        receipts = _receipt_rows(engine)
        assert len(receipts) == 2
        # The old receipt is never modified.
        assert dict(receipts[0]) == old_receipt
        # The new receipt carries the current semantics identity.
        from security_agent.assessment.semantics_identity import (
            get_semantics_identity,
        )

        assert receipts[1]["semantics_digest"] == get_semantics_identity()
    finally:
        engine.dispose()


def test_missing_receipt_falls_back_and_persists_a_successor(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-no-receipt.sqlite3")
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_delete"
            )
            connection.execute(text("DELETE FROM assessment_state_receipt"))

        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        # Missing receipt: ineligible, and the reuse gate persists a successor
        # even though the draft and fingerprint match.
        assert summary.prefilter_skipped_assessments == 0
        assert summary.persisted_assessments == 1

        assessments = _assessments(engine)
        assert len(assessments) == 2
        assert assessments[1]["supersedes_assessment_id"] == assessments[0]["id"]
        assert len(_receipt_rows(engine)) == 1
    finally:
        engine.dispose()


def test_stale_receipt_falls_back(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-stale.sqlite3")
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_update"
            )
            connection.execute(
                text(
                    "UPDATE assessment_state_receipt "
                    "SET semantics_digest = :digest"
                ),
                {"digest": "b" * 64},
            )

        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        assert summary.prefilter_skipped_assessments == 0
        assert summary.persisted_assessments == 1
        assert len(_assessments(engine)) == 2
        assert len(_receipt_rows(engine)) == 2
    finally:
        engine.dispose()


def test_invalid_receipt_falls_back(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-invalid.sqlite3")
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_update"
            )
            connection.execute(
                text(
                    "UPDATE assessment_state_receipt "
                    "SET manifest_digest = :digest"
                ),
                {"digest": "c" * 64},
            )

        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        assert summary.prefilter_skipped_assessments == 0
        assert summary.persisted_assessments == 1
        assert len(_assessments(engine)) == 2
    finally:
        engine.dispose()


def test_invalid_chain_falls_back_and_the_runner_fails_the_candidate(tmp_path):
    database = tmp_path / "prefilter-bad-chain.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        _set_inventory(engine, nginx_version="1.2.3")
        with engine.begin() as connection:
            # Rebuild the assessment table without the successor uniqueness
            # constraint so a branching state can be constructed on this
            # disposable database.
            connection.exec_driver_sql("PRAGMA legacy_alter_table=ON")
            ddl = connection.exec_driver_sql(
                "SELECT sql FROM sqlite_master "
                "WHERE type = 'table' AND name = 'assessment'"
            ).scalar_one()
            ddl = ddl.replace(
                "CREATE TABLE assessment (", "CREATE TABLE assessment_noguard (", 1
            )
            ddl, removed = re.subn(
                r",\s*CONSTRAINT uq_assessment_successor "
                r"UNIQUE \(supersedes_assessment_id\)",
                "",
                ddl,
            )
            assert removed == 1
            connection.exec_driver_sql(ddl)
            connection.exec_driver_sql(
                "INSERT INTO assessment_noguard SELECT * FROM assessment"
            )
            connection.exec_driver_sql("DROP TABLE assessment")
            connection.exec_driver_sql(
                "ALTER TABLE assessment_noguard RENAME TO assessment"
            )
            connection.exec_driver_sql("PRAGMA legacy_alter_table=OFF")

            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93101", external_id="oval:93101"
            )
            snapshot_id = _latest_sealed_snapshot_id(connection)
            root_id = _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
            )
            # Two successors of the same head: the chain branches.
            _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                supersedes=root_id,
            )
            _insert_assessment(
                connection,
                vulnerability_id=vulnerability_id,
                snapshot_id=snapshot_id,
                supersedes=root_id,
            )

        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        # Prefilter ineligible on the invalid chain; the full runner also
        # refuses to proceed and the candidate fails (rollback).
        assert summary.prefilter_skipped_assessments == 0
        assert summary.failed_assessments == 1
        assert summary.persisted_assessments == 0
    finally:
        engine.dispose()


def test_unsupported_distribution_falls_back_to_guard_skip(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-guard.sqlite3")
    try:
        # A valid stored result exists for the supported snapshot.
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        assert len(_assessments(engine)) == 1

        # Switch the inventory to an unsupported distribution: the newly
        # sealed snapshot is guard-rejected. The prefilter stays ineligible
        # and the full runner applies the guard without persisting anything.
        from security_agent.inventory import store as inventory_store

        inventory_store.set_os(engine, "present", "Debian", "12", "test://inventory")

        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        assert summary.prefilter_skipped_assessments == 0
        assert summary.persisted_assessments == 0
        assert summary.skipped_assessments == 1
        # No Assessment or receipt is created for a guard-rejected snapshot.
        assert len(_assessments(engine)) == 1
        assert len(_receipt_rows(engine)) == 1
        assert len(_outbox(engine)) == 1
    finally:
        engine.dispose()


def test_newer_sealed_snapshot_makes_the_receipt_not_current(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-currency.sqlite3")
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)

        # The receipt is scoped to the snapshot the phase actually assessed.
        receipt_snapshot_id = int(_receipt_rows(engine)[0]["inventory_snapshot_id"])

        # Seal a newer snapshot for the same asset (an inventory change). The
        # receipt's snapshot is no longer the latest sealed one.
        from security_agent.inventory import store as inventory_store

        inventory_store.set_nginx(
            engine,
            "present",
            package_name="nginx",
            package_version="1.2.4",
            installation_source="apt",
            source_reference="test://inventory",
        )

        with engine.connect() as connection:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            latest_snapshot_id = _latest_sealed_snapshot_id(connection)
            assert latest_snapshot_id != receipt_snapshot_id
            result = AssessmentPrefilter().evaluate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=receipt_snapshot_id,
            )
            connection.rollback()

        assert result.eligible is False
        assert result.reason == "invalid_stored_result"
        assert "snapshot_not_current" in result.details
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Fail-closed behavior: exceptions and transaction-release errors never
# become successful skips.
# ---------------------------------------------------------------------------


def test_prefilter_exception_fails_closed_to_the_full_path(tmp_path):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-explode.sqlite3")
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)

        summary = _run_phase(
            engine,
            [vulnerability_id],
            prefilter_enabled=True,
            prefilter=_ExplodingPrefilter(),
        )
        # The wrapper fails closed to ineligible; the full path still runs and
        # reuses the unchanged stored result through the reuse gate.
        assert summary.prefilter_skipped_assessments == 0
        assert summary.persisted_assessments == 0
        assert summary.unchanged_assessments == 1
    finally:
        engine.dispose()


def test_rollback_error_is_never_a_successful_skip(tmp_path, monkeypatch):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-rollback.sqlite3")
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)

        real_connect = engine.connect

        def _broken_connect(*args, **kwargs):
            return _BrokenRollbackConnection(real_connect(*args, **kwargs))

        monkeypatch.setattr(engine, "connect", _broken_connect)

        summary = _run_phase(
            engine,
            [vulnerability_id],
            prefilter_enabled=True,
            prefilter=_AlwaysEligiblePrefilter(),
        )
        assert summary.prefilter_skipped_assessments == 0
        assert summary.failed_assessments == 1
        assert summary.persisted_assessments == 0
    finally:
        engine.dispose()


def test_manual_assessment_never_uses_the_prefilter(tmp_path, monkeypatch):
    engine, vulnerability_id = _setup(tmp_path, "prefilter-manual.sqlite3")
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)

        def _explode(*args, **kwargs):
            raise AssertionError("the manual path must never use the prefilter")

        monkeypatch.setattr(AssessmentPrefilter, "evaluate", _explode)

        result = application.run_ubuntu_assessment(
            _settings(tmp_path / "prefilter-manual.sqlite3"),
            vulnerability_id=vulnerability_id,
        )
        # The reuse gate applies to the manual path: unchanged inputs reuse.
        assert result.skipped is True
        assert result.skip_reason == "unchanged_input_fingerprint"
    finally:
        engine.dispose()


def test_counter_reconciliation_with_mixed_outcomes(tmp_path):
    database = tmp_path / "prefilter-mixed.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        ids = []
        with engine.begin() as connection:
            for index in range(3):
                ids.append(
                    _seed_ubuntu_vulnerability(
                        connection,
                        cve_id="CVE-2026-9320{}".format(index),
                        external_id="oval:9320{}".format(index),
                    )
                )
        _set_inventory(engine, nginx_version="1.2.3")

        first = _run_phase(engine, ids, prefilter_enabled=True)
        assert first.persisted_assessments == 3
        assert first.prefilter_skipped_assessments == 0

        # One candidate changes state; the others stay eligible.
        _bump_vulnerability(engine, ids[1])

        second = _run_phase(engine, ids, prefilter_enabled=True)
        assert second.considered_vulnerabilities == 3
        assert (
            second.considered_vulnerabilities
            == second.persisted_assessments
            + second.unchanged_assessments
            + second.skipped_assessments
            + second.prefilter_skipped_assessments
            + second.failed_assessments
        )
        assert second.prefilter_skipped_assessments == 2
        assert second.persisted_assessments == 1
    finally:
        engine.dispose()


__all__ = []