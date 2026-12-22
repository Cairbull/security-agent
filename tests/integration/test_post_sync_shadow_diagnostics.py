"""Stage 2 post-sync shadow diagnostics integration tests.

These tests prove the shadow layer around ``_run_post_sync_ubuntu_assessment``
is diagnostic only: every candidate still executes the complete Assessment
path, persistence and Outbox behavior are unchanged, and each comparison
outcome is counted and (for critical/review findings) warning-logged with the
approved severity classes.

Fake validators inject fixed decisions to exercise the classification
matrix; the real validator covers the unchanged, guard and new-snapshot
scenarios against temporary migrated databases.
"""

import logging

from sqlalchemy import text

from security_agent import application
from security_agent.assessment.shadow_validation import (
    SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED,
    SHADOW_DECISION_ASSESS_NO_RECEIPT,
    ShadowValidationResult,
)
from security_agent.db import create_sqlite_engine

from test_ubuntu_assessment_runner import _set_inventory, _upgrade
from test_post_sync_assessment_state import (
    SOURCE_CODE,
    _seed_ubuntu_vulnerability,
    _session,
)


CVE_IDS = ("CVE-2026-94001", "CVE-2026-94002", "CVE-2026-94003")


class _FixedDecisionValidator:
    """Validator injecting one fixed decision for every candidate."""

    def __init__(self, decision):
        self._decision = decision

    def validate(self, connection, *, vulnerability_id, inventory_snapshot_id):
        return ShadowValidationResult(
            decision=self._decision,
            reasons=(),
            chain_head_assessment_id=None,
            receipt_id=None,
            receipt_manifest_digest=None,
            current_manifest_digest=None,
            semantics_match=None,
            changed_owners=(),
            validation_duration_ms=0.0,
        )


class _RaisingValidator:
    """Validator whose every call fails (fail-closed proof)."""

    def validate(self, connection, *, vulnerability_id, inventory_snapshot_id):
        raise RuntimeError("validator bug")


def _seed_candidates(engine):
    with engine.begin() as connection:
        return [
            _seed_ubuntu_vulnerability(
                connection, cve_id=cve_id, external_id="oval:{}".format(index)
            )
            for index, cve_id in enumerate(CVE_IDS, start=1)
        ]


def _run(engine, vulnerability_ids, shadow_validator=None):
    return application._run_post_sync_ubuntu_assessment(
        engine,
        source_code=SOURCE_CODE,
        session=_session(),
        terminal_vulnerability_ids=tuple(vulnerability_ids),
        shadow_validator=shadow_validator,
        prefilter_enabled=False,
    )


def _row_dump(engine, query):
    with engine.connect() as connection:
        return [tuple(row) for row in connection.execute(text(query)).all()]


# ---------------------------------------------------------------------------
# Real validator: unchanged, guard and new-snapshot scenarios
# ---------------------------------------------------------------------------


def test_first_pass_assessments_then_correct_skip_predictions(tmp_path):
    database = tmp_path / "shadow-diagnostics-basic.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        vulnerability_ids = _seed_candidates(engine)
        _set_inventory(engine, nginx_version="1.2.5")

        first = _run(engine, vulnerability_ids)
        assert first.status == "completed"
        assert first.persisted_assessments == 3
        assert first.shadow_correct_assessments == 3
        assert first.shadow_false_skips == 0
        assert first.shadow_conservative_misses == 0

        second = _run(engine, vulnerability_ids)
        assert second.persisted_assessments == 0
        assert second.unchanged_assessments == 3
        assert second.shadow_correct_skips == 3
        assert second.shadow_false_skips == 0

        # One receipt per persisted Assessment; the shadow wrote nothing.
        with engine.connect() as connection:
            assert connection.execute(
                text("SELECT COUNT(*) FROM assessment_state_receipt")
            ).scalar_one() == 3
    finally:
        engine.dispose()


def test_guard_skip_on_new_snapshot_is_not_comparable(tmp_path):
    database = tmp_path / "shadow-diagnostics-guard.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        vulnerability_ids = _seed_candidates(engine)
        _set_inventory(engine, nginx_version="1.2.5")
        first = _run(engine, vulnerability_ids)
        assert first.persisted_assessments == 3

        # A new sealed snapshot with an unsupported distribution: the shadow
        # scope changed (no receipt), so the full path guard-skips.
        _set_inventory(engine, os_name="Debian", os_version="13", nginx_version="1.2.5")
        second = _run(engine, vulnerability_ids)
        assert second.skipped_assessments == 3
        assert second.shadow_guard_skips == 3
        assert second.shadow_correct_skips == 0
        assert second.shadow_false_skips == 0
        assert second.shadow_false_skip_inconsistencies == 0
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Classification matrix at phase level (injected validators)
# ---------------------------------------------------------------------------


def test_false_skip_detector_with_skip_prediction(tmp_path, caplog):
    database = tmp_path / "shadow-diagnostics-false-skip-2.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        vulnerability_ids = _seed_candidates(engine)
        _set_inventory(engine, nginx_version="1.2.5")

        with caplog.at_level(logging.WARNING, logger="security_agent.application"):
            summary = _run(
                engine,
                vulnerability_ids,
                shadow_validator=_FixedDecisionValidator("WOULD_SKIP_UNCHANGED"),
            )

        # The full Assessment still persisted everything (no skipping), and
        # every contradiction is a critical false skip.
        assert summary.persisted_assessments == 3
        assert summary.shadow_false_skips == 3
        assert summary.shadow_assessment_errors_after_would_skip == 0
        messages = [
            record.getMessage()
            for record in caplog.records
            if record.name == "security_agent.application"
        ]
        assert len(messages) == 3
        assert all("false skip (critical)" in message for message in messages)
    finally:
        engine.dispose()


def test_guard_skip_contradiction_is_false_skip_inconsistency(tmp_path, caplog):
    database = tmp_path / "shadow-diagnostics-guard-inconsistent.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        vulnerability_ids = _seed_candidates(engine)
        # Unsupported distribution: the full path guard-skips every candidate.
        _set_inventory(engine, os_name="Debian", os_version="13", nginx_version="1.2.5")

        with caplog.at_level(logging.WARNING, logger="security_agent.application"):
            summary = _run(
                engine,
                vulnerability_ids,
                shadow_validator=_FixedDecisionValidator("WOULD_SKIP_UNCHANGED"),
            )

        assert summary.skipped_assessments == 3
        assert summary.shadow_false_skip_inconsistencies == 3
        assert summary.shadow_false_skips == 0
        messages = [
            record.getMessage()
            for record in caplog.records
            if record.name == "security_agent.application"
        ]
        assert len(messages) == 3
        assert all(
            "contradicts the validated receipt" in message for message in messages
        )
    finally:
        engine.dispose()


def test_assessment_error_after_would_skip_is_a_review_finding(tmp_path, caplog, monkeypatch):
    database = tmp_path / "shadow-diagnostics-error-after-skip.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        vulnerability_ids = _seed_candidates(engine)
        _set_inventory(engine, nginx_version="1.2.5")

        def _failing(_connection, **_kwargs):
            raise RuntimeError("assessment path failed")

        monkeypatch.setattr(application, "_assess_ubuntu_vulnerability", _failing)

        with caplog.at_level(logging.WARNING, logger="security_agent.application"):
            summary = _run(
                engine,
                vulnerability_ids,
                shadow_validator=_FixedDecisionValidator("WOULD_SKIP_UNCHANGED"),
            )

        assert summary.failed_assessments == 3
        # Distinct review category: not a proven false skip, not an
        # inconsistency — the failure alone proves nothing about the shadow.
        assert summary.shadow_assessment_errors_after_would_skip == 3
        assert summary.shadow_false_skips == 0
        assert summary.shadow_false_skip_inconsistencies == 0
        messages = [
            record.getMessage()
            for record in caplog.records
            if record.name == "security_agent.application"
        ]
        assert len(messages) == 3
        assert all(
            "does not by itself prove shadow validation was incorrect"
            in message
            for message in messages
        )
    finally:
        engine.dispose()


def test_conservative_miss_when_full_assessment_is_unchanged(tmp_path):
    database = tmp_path / "shadow-diagnostics-miss.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        vulnerability_ids = _seed_candidates(engine)
        _set_inventory(engine, nginx_version="1.2.5")

        first = _run(
            engine,
            vulnerability_ids,
            shadow_validator=_FixedDecisionValidator(
                SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED
            ),
        )
        assert first.persisted_assessments == 3
        assert first.shadow_correct_assessments == 3

        # Second pass: dependencies actually unchanged -> the full Assessment
        # is a fingerprint no-op while the shadow said reassess: a
        # conservative miss (performance opportunity), never an error.
        second = _run(
            engine,
            vulnerability_ids,
            shadow_validator=_FixedDecisionValidator(
                SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED
            ),
        )
        assert second.unchanged_assessments == 3
        assert second.shadow_conservative_misses == 3
        assert second.shadow_false_skips == 0
    finally:
        engine.dispose()


def test_raising_validator_fails_closed_and_phase_continues(tmp_path, caplog):
    database = tmp_path / "shadow-diagnostics-raising.sqlite3"
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        vulnerability_ids = _seed_candidates(engine)
        _set_inventory(engine, nginx_version="1.2.5")

        with caplog.at_level(logging.WARNING, logger="security_agent.application"):
            summary = _run(engine, vulnerability_ids, shadow_validator=_RaisingValidator())

        # The full Assessment persisted everything despite the validator bug.
        assert summary.status == "completed"
        assert summary.persisted_assessments == 3
        assert summary.failed_assessments == 0
        assert summary.shadow_correct_assessments == 3
        messages = [
            record.getMessage()
            for record in caplog.records
            if record.name == "security_agent.application"
        ]
        assert any("raised unexpectedly" in message for message in messages)
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Shadow never changes persistence (equivalence at test level)
# ---------------------------------------------------------------------------


def _persistence_fingerprint(engine):
    """Assessment, receipt and Outbox rows that must be shadow-independent."""
    return {
        "assessments": _row_dump(
            engine,
            "SELECT vulnerability_id, status, input_fingerprint "
            "FROM assessment ORDER BY vulnerability_id, status",
        ),
        "receipts": _row_dump(
            engine,
            "SELECT assessment_id, vulnerability_id, inventory_snapshot_id, "
            "manifest_digest FROM assessment_state_receipt "
            "ORDER BY assessment_id",
        ),
        "outbox": _row_dump(
            engine,
            "SELECT event_key, channel, status FROM outbox_message ORDER BY event_key",
        ),
    }


def test_shadow_validation_never_changes_persistence(tmp_path):
    # Two identically seeded databases: one runs with the production
    # validator, the other with an instant no-receipt validator. Every
    # persisted Assessment, receipt and Outbox row must be identical.
    summaries = {}
    fingerprints = {}
    for label, validator in (
        ("production", None),
        ("null", _FixedDecisionValidator(SHADOW_DECISION_ASSESS_NO_RECEIPT)),
    ):
        database = tmp_path / "shadow-equivalence-{}.sqlite3".format(label)
        _upgrade(database)
        engine = create_sqlite_engine(database)
        try:
            vulnerability_ids = _seed_candidates(engine)
            _set_inventory(engine, nginx_version="1.2.5")
            summaries[label] = _run(engine, vulnerability_ids, shadow_validator=validator)
            fingerprints[label] = _persistence_fingerprint(engine)
        finally:
            engine.dispose()

    production, null = summaries["production"], summaries["null"]
    assert production.persisted_assessments == null.persisted_assessments == 3
    assert production.unchanged_assessments == null.unchanged_assessments
    assert production.skipped_assessments == null.skipped_assessments
    assert production.failed_assessments == null.failed_assessments
    assert fingerprints["production"] == fingerprints["null"]
    # The shadow counters differ by design (diagnostics), the persistence
    # accounting does not.
    assert production.shadow_correct_assessments == 3
    assert null.shadow_correct_assessments == 3