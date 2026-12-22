"""Integration tests for the post-sync Ubuntu Assessment phase.

Each scenario drives ``application._run_source_sync`` through the public
``run_*_sync`` wrappers with a fake ``run_source_sync`` that returns a
controlled ``SyncResult``, so derivation, isolation and idempotency of the
post-sync phase are exercised end to end against a temporary database. No
network access happens: collectors and HTTP clients are replaced.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from security_agent import application
from security_agent.assessment_notification_integration import (
    AssessmentNotificationIntegration,
)
from security_agent.config import Settings
from security_agent.sources.models import SyncPageError
from security_agent.sync.models import SyncResult
from security_agent.sync.scheduler_models import ScheduleAction
from security_agent.sync.session_state import (
    SESSION_FORMAT_VERSION,
    ActiveSyncSession,
    serialize_active_sync_session,
)
from test_ubuntu_assessment_runner import (
    NVD_EXTRACTOR,
    NOW,
    UBUNTU_EXTRACTOR,
    _assessments,
    _outbox,
    _seed_extraction,
    _seed_nvd_claim,
    _seed_record,
    _seed_ubuntu_claims,
    _seed_vulnerability,
    _set_inventory,
    _upgrade,
)

# The seeded correlations use NOW; the session cutoff must be earlier so the
# earlier-pass derivation query selects them.
SESSION_CREATED = datetime(2026, 2, 3, 3, 5, 6, tzinfo=timezone.utc)
PRE_CUTOFF = "2026-02-03T02:05:06.123456Z"


def _settings(database_path):
    return Settings(database_path=database_path, log_level="INFO")


def _enable_source(engine, source_code):
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE source SET enabled = 1 WHERE code = :code"),
            {"code": source_code},
        )


def _session(session_id="session-1", created_at=SESSION_CREATED):
    window_start = created_at - timedelta(hours=2)
    target_watermark = created_at + timedelta(hours=1)
    return ActiveSyncSession(
        version=SESSION_FORMAT_VERSION,
        session_id=session_id,
        mode="incremental",
        phase="incremental",
        window_index=0,
        window_start=window_start,
        window_end=target_watermark,
        created_at=created_at,
        incremental_start=window_start,
        target_watermark=target_watermark,
        incremental_overlap_days=1,
    )


def _set_active_session(engine, source_code, session):
    with engine.begin() as connection:
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = :code"), {"code": source_code}
        ).scalar_one()
        connection.execute(
            text(
                "UPDATE source_sync_state "
                "SET active_sync_session = :session, data_watermark = :watermark "
                "WHERE source_id = :source_id"
            ),
            {
                "session": serialize_active_sync_session(session),
                # SchedulerState requires a data_watermark for an active
                # non-initial session, mirroring the engine's own state.
                "watermark": "2026-02-03T00:00:00Z",
                "source_id": source_id,
            },
        )


def _set_page_error(engine, source_code, session):
    with engine.begin() as connection:
        source_id = connection.execute(
            text("SELECT id FROM source WHERE code = :code"), {"code": source_code}
        ).scalar_one()
        connection.execute(
            SyncPageError.__table__.insert().values(
                source_id=source_id,
                page_error_key="a" * 64,
                session_id=session.session_id,
                phase=session.phase,
                window_index=session.window_index,
                failure_count=1,
                next_retry_at="2020-01-01T00:00:00Z",
                created_at=NOW,
                updated_at=NOW,
            )
        )


def _seed_ubuntu_vulnerability(connection, *, cve_id, external_id):
    vulnerability_id, identifier_id = _seed_vulnerability(connection, cve_id=cve_id)
    record_id, revision_id, *_ = _seed_record(
        connection,
        source_code="ubuntu_oval_cve_resolute",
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


def _terminal_result(source_code, vulnerability_ids=()):
    return SyncResult(
        source_code=source_code,
        source_run_id=1,
        status="succeeded",
        records_received=1,
        records_processed=1,
        records_created=1,
        records_updated=0,
        next_cursor=None,
        more_pages=False,
        session_pending=False,
        vulnerability_ids=tuple(vulnerability_ids),
    )


def _pending_result(source_code):
    return SyncResult(
        source_code=source_code,
        source_run_id=1,
        status="succeeded",
        records_received=1,
        records_processed=1,
        records_created=1,
        records_updated=0,
        next_cursor="cursor-2",
        more_pages=True,
        session_pending=True,
    )


class _DummyClient:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def _isolate_sync(monkeypatch, source_code, result):
    """Replace the sync engine, collector and HTTP client with inert fakes."""
    monkeypatch.setattr(
        application, "run_source_sync", lambda _engine, _collector, **_kwargs: result
    )
    monkeypatch.setattr(
        application,
        {"nvd": "NvdCollector", "ubuntu_oval_cve_resolute": "UbuntuOvalCollector"}[
            source_code
        ],
        lambda *_args, **_kwargs: object(),
    )
    monkeypatch.setattr(
        application,
        {
            "nvd": "create_nvd_http_client",
            "ubuntu_oval_cve_resolute": "create_ubuntu_oval_http_client",
        }[source_code],
        lambda _settings: _DummyClient(),
    )


# ---------------------------------------------------------------------------
# Earlier-pass derivation and terminal union
# ---------------------------------------------------------------------------


def test_terminal_sync_assesses_earlier_pass_and_terminal_ids(tmp_path, monkeypatch):
    database = tmp_path / "ps1.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            first_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91001", external_id="oval:1"
            )
            second_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91002", external_id="oval:2"
            )
        _set_inventory(engine, nginx_version="1.2.3")
        _enable_source(engine, "ubuntu_oval_cve_resolute")
        _set_active_session(
            engine, "ubuntu_oval_cve_resolute", _session()
        )
        # The terminal pass only reports the second vulnerability; the first
        # was correlated during an earlier pass of the same session.
        _isolate_sync(
            monkeypatch,
            "ubuntu_oval_cve_resolute",
            _terminal_result("ubuntu_oval_cve_resolute", (second_id,)),
        )

        outcome = application.run_ubuntu_oval_sync(_settings(database))

        assert outcome.decision.action is ScheduleAction.CONTINUE_SESSION
        assert outcome.sync_result is not None
        summary = outcome.post_sync_assessment
        assert summary is not None
        assert summary.status == "completed"
        assert summary.inventory_snapshot_id is not None
        assert summary.considered_vulnerabilities == 2
        assert summary.persisted_assessments == 2
        assert summary.unchanged_assessments == 0
        assert summary.skipped_assessments == 0
        assert summary.failed_assessments == 0

        assessments = _assessments(engine)
        assert len(assessments) == 2
        assert {row["status"] for row in assessments} == {"affected"}
        messages = _outbox(engine)
        assert len(messages) == 2
        assert all(message["channel"] == "telegram" for message in messages)
    finally:
        engine.dispose()


def test_pre_session_and_non_ubuntu_correlations_are_not_assessed(
    tmp_path, monkeypatch
):
    database = tmp_path / "ps2.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            # Ubuntu-correlated during the session: assessed.
            in_window_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91003", external_id="oval:3"
            )
            # Ubuntu-correlated, but the correlation predates the session.
            stale_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91004", external_id="oval:4"
            )
            # NVD-only correlation: never Ubuntu-assessed.
            nvd_only_id, nvd_identifier_id = _seed_vulnerability(
                connection, cve_id="CVE-2026-91005"
            )
            _seed_record(
                connection,
                source_code="nvd",
                vulnerability_id=nvd_only_id,
                identifier_id=nvd_identifier_id,
                external_id="CVE-2026-91005",
            )
            connection.execute(
                text(
                    "UPDATE vulnerability_source_record SET created_at = :old "
                    "WHERE vulnerability_id = :vulnerability_id"
                ),
                {"old": PRE_CUTOFF, "vulnerability_id": stale_id},
            )
        _set_inventory(engine, nginx_version="1.2.3")
        _enable_source(engine, "ubuntu_oval_cve_resolute")
        _set_active_session(
            engine, "ubuntu_oval_cve_resolute", _session()
        )
        _isolate_sync(
            monkeypatch,
            "ubuntu_oval_cve_resolute",
            _terminal_result("ubuntu_oval_cve_resolute", ()),
        )

        outcome = application.run_ubuntu_oval_sync(_settings(database))

        summary = outcome.post_sync_assessment
        assert summary is not None
        assert summary.status == "completed"
        assert summary.considered_vulnerabilities == 1
        assert summary.persisted_assessments == 1

        assessments = _assessments(engine)
        assert len(assessments) == 1
        assert assessments[0]["status"] == "affected"
        assert len(_outbox(engine)) == 1
        assert in_window_id >= 1
    finally:
        engine.dispose()


def test_derivation_is_scoped_to_the_current_source(tmp_path, monkeypatch):
    database = tmp_path / "ps3.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            # Correlated by both NVD and Ubuntu during the session: candidate.
            shared_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91006", external_id="oval:5"
            )
            nvd_record_id, nvd_revision_id, *_ = _seed_record(
                connection,
                source_code="nvd",
                vulnerability_id=shared_id,
                identifier_id=_lookup_identifier(connection, shared_id),
                external_id="CVE-2026-91006",
            )
            nvd_extraction_id = _seed_extraction(
                connection,
                record_id=nvd_record_id,
                revision_id=nvd_revision_id,
                extractor_code=NVD_EXTRACTOR,
                claims_count=1,
            )
            _seed_nvd_claim(
                connection,
                vulnerability_id=shared_id,
                record_id=nvd_record_id,
                revision_id=nvd_revision_id,
                extraction_id=nvd_extraction_id,
            )
            # Ubuntu-only correlation during the session, but the current
            # source is NVD: not a candidate for this source's derivation.
            ubuntu_only_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91007", external_id="oval:6"
            )
        _set_inventory(engine, nginx_version="1.2.3")
        _enable_source(engine, "nvd")
        _set_active_session(engine, "nvd", _session())
        _isolate_sync(
            monkeypatch,
            "nvd",
            _terminal_result("nvd", ()),
        )

        outcome = application.run_nvd_sync(_settings(database))

        summary = outcome.post_sync_assessment
        assert summary is not None
        assert summary.status == "completed"
        assert summary.considered_vulnerabilities == 1
        assert summary.persisted_assessments == 1
        assessments = _assessments(engine)
        assert len(assessments) == 1
        assert len(_outbox(engine)) == 1
        assert ubuntu_only_id != shared_id
    finally:
        engine.dispose()


def _lookup_identifier(connection, vulnerability_id):
    from security_agent.vulnerability.models import VulnerabilityIdentifier

    return connection.execute(
        text(
            "SELECT id FROM vulnerability_identifier "
            "WHERE vulnerability_id = :vulnerability_id"
        ),
        {"vulnerability_id": vulnerability_id},
    ).scalar_one()


# ---------------------------------------------------------------------------
# Scheduler gating: terminal vs bounded passes, RETRY_PAGE
# ---------------------------------------------------------------------------


def test_retry_page_terminal_pass_uses_pre_run_session(tmp_path, monkeypatch):
    database = tmp_path / "ps4.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91008", external_id="oval:7"
            )
        _set_inventory(engine, nginx_version="1.2.3")
        _enable_source(engine, "ubuntu_oval_cve_resolute")
        session = _session()
        _set_active_session(engine, "ubuntu_oval_cve_resolute", session)
        _set_page_error(engine, "ubuntu_oval_cve_resolute", session)
        _isolate_sync(
            monkeypatch,
            "ubuntu_oval_cve_resolute",
            _terminal_result("ubuntu_oval_cve_resolute", ()),
        )

        outcome = application.run_ubuntu_oval_sync(_settings(database))

        assert outcome.decision.action is ScheduleAction.RETRY_PAGE
        summary = outcome.post_sync_assessment
        assert summary is not None
        assert summary.status == "completed"
        assert summary.considered_vulnerabilities == 1
        assert summary.persisted_assessments == 1
        assert len(_assessments(engine)) == 1
    finally:
        engine.dispose()


def test_non_terminal_pass_does_not_run_the_phase(tmp_path, monkeypatch):
    database = tmp_path / "ps5.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91009", external_id="oval:8"
            )
        _set_inventory(engine, nginx_version="1.2.3")
        _enable_source(engine, "ubuntu_oval_cve_resolute")
        _isolate_sync(
            monkeypatch,
            "ubuntu_oval_cve_resolute",
            _pending_result("ubuntu_oval_cve_resolute"),
        )

        outcome = application.run_ubuntu_oval_sync(_settings(database))

        assert outcome.sync_result is not None
        assert outcome.sync_result.session_pending is True
        assert outcome.post_sync_assessment is None
        assert _assessments(engine) == []
        assert _outbox(engine) == []
    finally:
        engine.dispose()


def test_single_pass_without_session_uses_terminal_ids_only(
    tmp_path, monkeypatch
):
    database = tmp_path / "ps6.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            reported_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91010", external_id="oval:9"
            )
            silent_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91011", external_id="oval:10"
            )
        _set_inventory(engine, nginx_version="1.2.3")
        _enable_source(engine, "ubuntu_oval_cve_resolute")
        _isolate_sync(
            monkeypatch,
            "ubuntu_oval_cve_resolute",
            _terminal_result("ubuntu_oval_cve_resolute", (reported_id,)),
        )

        outcome = application.run_ubuntu_oval_sync(_settings(database))

        summary = outcome.post_sync_assessment
        assert summary is not None
        assert summary.status == "completed"
        assert summary.considered_vulnerabilities == 1
        assert summary.persisted_assessments == 1
        assessments = _assessments(engine)
        assert len(assessments) == 1
        assert silent_id != reported_id
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Failure semantics
# ---------------------------------------------------------------------------


def test_missing_inventory_skips_the_phase_once(tmp_path, monkeypatch):
    database = tmp_path / "ps7.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91012", external_id="oval:11"
            )
        # No Inventory snapshot is sealed in this database.
        _enable_source(engine, "ubuntu_oval_cve_resolute")
        _isolate_sync(
            monkeypatch,
            "ubuntu_oval_cve_resolute",
            _terminal_result("ubuntu_oval_cve_resolute", ()),
        )

        outcome = application.run_ubuntu_oval_sync(_settings(database))

        assert outcome.sync_result is not None
        assert outcome.sync_result.status == "succeeded"
        summary = outcome.post_sync_assessment
        assert summary is not None
        assert summary.status == "skipped"
        assert summary.reason_code == "inventory_snapshot_missing"
        assert summary.inventory_snapshot_id is None
        assert summary.considered_vulnerabilities == 0
        assert summary.persisted_assessments == 0
        assert summary.failed_assessments == 0
        assert _assessments(engine) == []
        assert _outbox(engine) == []
    finally:
        engine.dispose()


class _FailingNotificationIntegration:
    """Delegates to the real integration but fails for one vulnerability."""

    def __init__(self, failing_vulnerability_id):
        self._real = AssessmentNotificationIntegration()
        self._failing_vulnerability_id = failing_vulnerability_id

    def persist(self, connection, draft, **kwargs):
        if draft.assessment.vulnerability_id == self._failing_vulnerability_id:
            raise RuntimeError("simulated assessment persistence failure")
        return self._real.persist(connection, draft, **kwargs)


def test_individual_assessment_failure_is_isolated(tmp_path, monkeypatch):
    database = tmp_path / "ps8.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            first_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91013", external_id="oval:12"
            )
            second_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91014", external_id="oval:13"
            )
        _set_inventory(engine, nginx_version="1.2.3")
        _enable_source(engine, "ubuntu_oval_cve_resolute")
        _isolate_sync(
            monkeypatch,
            "ubuntu_oval_cve_resolute",
            _terminal_result(
                "ubuntu_oval_cve_resolute", (first_id, second_id)
            ),
        )
        monkeypatch.setattr(
            application,
            "AssessmentNotificationIntegration",
            lambda: _FailingNotificationIntegration(first_id),
        )

        outcome = application.run_ubuntu_oval_sync(_settings(database))

        assert outcome.sync_result is not None
        assert outcome.sync_result.status == "succeeded"
        summary = outcome.post_sync_assessment
        assert summary is not None
        assert summary.status == "completed"
        assert summary.considered_vulnerabilities == 2
        assert summary.persisted_assessments == 1
        assert summary.failed_assessments == 1

        # Only the surviving vulnerability has persisted rows; the failed
        # transaction left no partial Assessment or Outbox state.
        assessments = _assessments(engine)
        assert len(assessments) == 1
        assert len(_outbox(engine)) == 1
    finally:
        engine.dispose()


def test_phase_level_failure_preserves_sync_result(tmp_path, monkeypatch):
    database = tmp_path / "ps9.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91015", external_id="oval:14"
            )
        _set_inventory(engine, nginx_version="1.2.3")
        _enable_source(engine, "ubuntu_oval_cve_resolute")
        _isolate_sync(
            monkeypatch,
            "ubuntu_oval_cve_resolute",
            _terminal_result("ubuntu_oval_cve_resolute", ()),
        )

        def _explode(_engine):
            raise RuntimeError("simulated phase-level failure")

        monkeypatch.setattr(
            application, "_latest_sealed_inventory_snapshot_id", _explode
        )

        outcome = application.run_ubuntu_oval_sync(_settings(database))

        # The sync itself still succeeded; only the phase reports failure.
        assert outcome.sync_result is not None
        assert outcome.sync_result.status == "succeeded"
        summary = outcome.post_sync_assessment
        assert summary is not None
        assert summary.status == "failed"
        assert summary.reason_code == "assessment_phase_failed"
        assert summary.inventory_snapshot_id is None
        assert _assessments(engine) == []
        assert _outbox(engine) == []
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Idempotency
# ---------------------------------------------------------------------------


def test_rerun_is_idempotent(tmp_path, monkeypatch):
    database = tmp_path / "ps10.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91016", external_id="oval:15"
            )
        _set_inventory(engine, nginx_version="1.2.3")
        _enable_source(engine, "ubuntu_oval_cve_resolute")
        _isolate_sync(
            monkeypatch,
            "ubuntu_oval_cve_resolute",
            _terminal_result("ubuntu_oval_cve_resolute", (vulnerability_id,)),
        )

        settings = _settings(database)
        first = application.run_ubuntu_oval_sync(settings)
        assert first.post_sync_assessment is not None
        assert first.post_sync_assessment.status == "completed"
        assert first.post_sync_assessment.persisted_assessments == 1

        # A second terminal run with unchanged inputs must not duplicate the
        # Assessment or the Outbox notification.
        second = application.run_ubuntu_oval_sync(settings)
        assert second.post_sync_assessment is not None
        assert second.post_sync_assessment.status == "completed"
        assert second.post_sync_assessment.considered_vulnerabilities == 1
        assert second.post_sync_assessment.persisted_assessments == 0
        assert second.post_sync_assessment.prefilter_skipped_assessments == 1
        assert second.post_sync_assessment.unchanged_assessments == 0

        assert len(_assessments(engine)) == 1
        assert len(_outbox(engine)) == 1
    finally:
        engine.dispose()


def test_rerun_with_prefilter_explicitly_disabled_uses_shadow_and_full_path(
    tmp_path, monkeypatch
):
    database = tmp_path / "ps10-shadow.sqlite3"
    _upgrade(database)
    from security_agent.db import create_sqlite_engine

    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-91017", external_id="oval:16"
            )
        _set_inventory(engine, nginx_version="1.2.3")
        _enable_source(engine, "ubuntu_oval_cve_resolute")
        _isolate_sync(
            monkeypatch,
            "ubuntu_oval_cve_resolute",
            _terminal_result("ubuntu_oval_cve_resolute", (vulnerability_id,)),
        )

        settings = Settings(
            database_path=database,
            log_level="INFO",
            assessment_prefilter_enabled=False,
        )
        first = application.run_ubuntu_oval_sync(settings)
        assert first.post_sync_assessment is not None
        assert first.post_sync_assessment.persisted_assessments == 1

        second = application.run_ubuntu_oval_sync(settings)
        assert second.post_sync_assessment is not None
        assert second.post_sync_assessment.status == "completed"
        assert second.post_sync_assessment.considered_vulnerabilities == 1
        assert second.post_sync_assessment.persisted_assessments == 0
        assert second.post_sync_assessment.unchanged_assessments == 1
        assert second.post_sync_assessment.prefilter_skipped_assessments == 0

        assert len(_assessments(engine)) == 1
        assert len(_outbox(engine)) == 1
    finally:
        engine.dispose()