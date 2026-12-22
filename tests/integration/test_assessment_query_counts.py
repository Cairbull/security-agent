"""Regression tests for Assessment query counts and repeated query patterns.

These tests count SQL statements through a SQLAlchemy event listener. They use
upper bounds rather than exact totals so harmless query-shape changes pass,
while N+1 regressions and repeated identical loads fail. Transaction control
statements are not counted.
"""

from dataclasses import replace

from sqlalchemy import select

from security_agent import application
from security_agent.assessment.dto import (
    AssessmentDraft,
    InventoryComponentInputDraft,
)
from security_agent.assessment.fingerprint import AssessmentFingerprintService
from security_agent.assessment.hashing import InputContentHasher
from security_agent.assessment.persistence import AssessmentPersistenceService
from security_agent.assessment.shadow_validation import (
    SHADOW_DECISION_SKIP_UNCHANGED,
    ShadowAssessmentValidator,
)
from security_agent.assessment.stored_result_integrity import (
    StoredResultIntegrityValidator,
)
from security_agent.config import Settings
from security_agent.db import create_sqlite_engine
from security_agent.vulnerability.models import Assessment

from _query_counter import QueryCounter
from test_assessment_persistence import (
    _connection_with_physical_transaction,
    _draft as _persistence_draft,
    _seed as _seed_persistence_rows,
    _upgrade as _upgrade_persistence,
)
from test_post_sync_assessment_state import _seed_ubuntu_vulnerability
from test_prefilter_post_sync import (
    _bump_vulnerability,
    _run_phase,
    _setup as _setup_prefilter,
)
from test_stored_result_integrity import _setup as _setup_integrity
from test_ubuntu_assessment_runner import (
    _set_inventory,
    _upgrade,
)


# Upper bounds with modest headroom over measured counts. These are
# intentionally loose (not exact totals); stages that remove queries tighten
# the relevant constants, while N+1 and repeated-load regressions fail.
POST_SYNC_FRESH_TOTAL_MAX = 50
POST_SYNC_FRESH_WRITES_MAX = 12
POST_SYNC_UNCHANGED_TOTAL_MAX = 50
POST_SYNC_SUCCESSOR_TOTAL_MAX = 72
POST_SYNC_SUCCESSOR_WRITES_MAX = 12
POST_SYNC_PREFILTER_SKIP_TOTAL_MAX = 24
POST_SYNC_PREFILTER_FALLBACK_TOTAL_MAX = 80
POST_SYNC_PREFILTER_FALLBACK_WRITES_MAX = 12
POST_SYNC_REPEAT_TEMPLATE_MAX = 6

MANUAL_FRESH_TOTAL_MAX = 45
MANUAL_FRESH_WRITES_MAX = 12
MANUAL_UNCHANGED_TOTAL_MAX = 41

HASHER_SMALL_READS_MAX = 2
HASHER_INPUT_GROWTH_MAX = 1
HASHER_INPUT_REPEAT_MAX = 1

VALIDATOR_READS_MAX = 12
VALIDATOR_REPEAT_MAX = 1
SHADOW_READS_MAX = 7
SHADOW_REPEAT_MAX = 1


def test_post_sync_flag_off_fresh_query_counts(tmp_path):
    engine, vulnerability_id = _setup_prefilter(tmp_path, "queries-off-fresh.sqlite3")
    try:
        counter = QueryCounter().attach(engine)
        summary = _run_phase(engine, [vulnerability_id])
        assert summary.persisted_assessments == 1
        assert counter.total <= POST_SYNC_FRESH_TOTAL_MAX
        assert counter.writes <= POST_SYNC_FRESH_WRITES_MAX
        assert counter.max_template_repeats() <= POST_SYNC_REPEAT_TEMPLATE_MAX
    finally:
        engine.dispose()


def test_post_sync_flag_off_unchanged_query_counts(tmp_path):
    engine, vulnerability_id = _setup_prefilter(
        tmp_path, "queries-off-unchanged.sqlite3"
    )
    try:
        _run_phase(engine, [vulnerability_id])
        counter = QueryCounter().attach(engine)
        summary = _run_phase(engine, [vulnerability_id])
        assert summary.unchanged_assessments == 1
        assert summary.persisted_assessments == 0
        assert counter.writes == 0
        assert counter.total <= POST_SYNC_UNCHANGED_TOTAL_MAX
        assert counter.max_template_repeats() <= POST_SYNC_REPEAT_TEMPLATE_MAX
    finally:
        engine.dispose()


def test_post_sync_flag_off_successor_query_counts(tmp_path):
    engine, vulnerability_id = _setup_prefilter(
        tmp_path, "queries-off-successor.sqlite3"
    )
    try:
        _run_phase(engine, [vulnerability_id])
        _bump_vulnerability(engine, vulnerability_id)
        counter = QueryCounter().attach(engine)
        summary = _run_phase(engine, [vulnerability_id])
        assert summary.persisted_assessments == 1
        assert counter.writes <= POST_SYNC_SUCCESSOR_WRITES_MAX
        assert counter.total <= POST_SYNC_SUCCESSOR_TOTAL_MAX
        assert counter.max_template_repeats() <= POST_SYNC_REPEAT_TEMPLATE_MAX
    finally:
        engine.dispose()


def test_post_sync_flag_on_eligible_skip_query_counts(tmp_path):
    engine, vulnerability_id = _setup_prefilter(
        tmp_path, "queries-prefilter-skip.sqlite3"
    )
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        counter = QueryCounter().attach(engine)
        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        assert summary.prefilter_skipped_assessments == 1
        assert summary.persisted_assessments == 0
        assert counter.writes == 0
        assert counter.total <= POST_SYNC_PREFILTER_SKIP_TOTAL_MAX
        assert counter.max_template_repeats() <= POST_SYNC_REPEAT_TEMPLATE_MAX
    finally:
        engine.dispose()


def test_post_sync_flag_on_ineligible_fallback_query_counts(tmp_path):
    engine, vulnerability_id = _setup_prefilter(
        tmp_path, "queries-prefilter-fallback.sqlite3"
    )
    try:
        _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        _bump_vulnerability(engine, vulnerability_id)
        counter = QueryCounter().attach(engine)
        summary = _run_phase(engine, [vulnerability_id], prefilter_enabled=True)
        assert summary.prefilter_skipped_assessments == 0
        assert summary.persisted_assessments == 1
        assert counter.writes <= POST_SYNC_PREFILTER_FALLBACK_WRITES_MAX
        assert counter.total <= POST_SYNC_PREFILTER_FALLBACK_TOTAL_MAX
        assert counter.max_template_repeats() <= POST_SYNC_REPEAT_TEMPLATE_MAX
    finally:
        engine.dispose()


def _manual_setup(tmp_path, name):
    database = tmp_path / name
    _upgrade(database)
    engine = create_sqlite_engine(database)
    try:
        with engine.begin() as connection:
            vulnerability_id = _seed_ubuntu_vulnerability(
                connection, cve_id="CVE-2026-93900", external_id="oval:93900"
            )
        _set_inventory(engine, nginx_version="1.2.3")
    finally:
        engine.dispose()
    return database, vulnerability_id


def _with_counted_application_engine(monkeypatch):
    counter = QueryCounter()
    original = application.create_sqlite_engine

    def _create(database_path):
        engine = original(database_path)
        counter.attach(engine)
        return engine

    monkeypatch.setattr(application, "create_sqlite_engine", _create)
    return counter


def test_manual_run_ubuntu_assessment_query_counts(tmp_path, monkeypatch):
    database, vulnerability_id = _manual_setup(
        tmp_path, "queries-manual.sqlite3"
    )
    settings = Settings(database_path=database, log_level="INFO")
    counter = _with_counted_application_engine(monkeypatch)

    first = application.run_ubuntu_assessment(
        settings, vulnerability_id=vulnerability_id
    )
    assert first.persisted is True
    assert counter.writes <= MANUAL_FRESH_WRITES_MAX
    assert counter.total <= MANUAL_FRESH_TOTAL_MAX
    assert counter.max_template_repeats() <= POST_SYNC_REPEAT_TEMPLATE_MAX

    counter.reset()
    second = application.run_ubuntu_assessment(
        settings, vulnerability_id=vulnerability_id
    )
    assert second.skipped is True
    assert counter.writes == 0
    assert counter.total <= MANUAL_UNCHANGED_TOTAL_MAX


def test_hasher_query_count_does_not_scale_with_input_count(tmp_path):
    database = tmp_path / "queries-hasher.sqlite3"
    _upgrade_persistence(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed_persistence_rows(engine)
        full_draft = _persistence_draft(data)
        component_input = full_draft.inputs[0]
        connection = _connection_with_physical_transaction(engine)
        try:
            service = AssessmentFingerprintService()
            hasher = InputContentHasher()
            counter = QueryCounter().attach(engine)

            small = AssessmentDraft(
                full_draft.assessment,
                (component_input,),
                (full_draft.evidence[0],),
            )
            service.compute_for_draft(connection, small, hasher)
            small_reads = counter.reads
            assert counter.writes == 0
            assert small_reads <= HASHER_SMALL_READS_MAX

            large_inputs = (component_input,) + tuple(
                InventoryComponentInputDraft(
                    "nginx-{}".format(index),
                    component_input.selection_reason,
                    component_input.inventory_component_id,
                )
                for index in range(1, 20)
            )
            large = AssessmentDraft(
                full_draft.assessment,
                large_inputs,
                (full_draft.evidence[0],),
            )
            counter.reset()
            service.compute_for_draft(connection, large, hasher)
            large_reads = counter.reads
            assert counter.writes == 0
            assert large_reads <= small_reads + HASHER_INPUT_GROWTH_MAX
            assert counter.max_template_repeats() <= HASHER_INPUT_REPEAT_MAX
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_hasher_mixed_input_types_query_count_is_bounded(tmp_path):
    database = tmp_path / "queries-hasher-mixed.sqlite3"
    _upgrade_persistence(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed_persistence_rows(engine)
        full_draft = _persistence_draft(data)
        connection = _connection_with_physical_transaction(engine)
        try:
            service = AssessmentFingerprintService()
            hasher = InputContentHasher()
            counter = QueryCounter().attach(engine)

            service.compute_for_draft(connection, full_draft, hasher)
            base_reads = counter.reads
            assert counter.writes == 0

            repeated_inputs = tuple(
                replace(
                    item,
                    input_key=(
                        item.input_key
                        if index == 0
                        else "{}-{}".format(item.input_key, index)
                    ),
                )
                for index in range(4)
                for item in full_draft.inputs
            )
            repeated = AssessmentDraft(
                full_draft.assessment, repeated_inputs, full_draft.evidence
            )
            counter.reset()
            service.compute_for_draft(connection, repeated, hasher)
            assert counter.writes == 0
            assert counter.reads <= base_reads + HASHER_INPUT_GROWTH_MAX
            assert counter.max_template_repeats() <= HASHER_INPUT_REPEAT_MAX
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_prepared_fingerprint_persistence_reuses_hashes_without_reads(tmp_path):
    database = tmp_path / "queries-prepared-persist.sqlite3"
    _upgrade_persistence(database)
    engine = create_sqlite_engine(database)
    try:
        data = _seed_persistence_rows(engine)
        draft = _persistence_draft(data)
        connection = _connection_with_physical_transaction(engine)
        try:
            prepared = AssessmentFingerprintService().prepare_for_draft(
                connection, draft, InputContentHasher()
            )
            counter = QueryCounter().attach(engine)
            result = AssessmentPersistenceService().persist(
                connection, draft, prepared_fingerprint=prepared
            )
            assert result.input_fingerprint == prepared.fingerprint
            assert counter.reads <= 7
            assert counter.writes <= 12
            assert counter.max_read_template_repeats() <= 1
            connection.rollback()
        finally:
            connection.close()
    finally:
        engine.dispose()


def test_validator_query_count_bounds(tmp_path):
    engine, _data, _persisted = _setup_integrity(
        tmp_path, "queries-validator.sqlite3"
    )
    try:
        counter = QueryCounter().attach(engine)
        with engine.connect() as connection:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    select(Assessment.__table__).order_by(Assessment.__table__.c.id)
                ).mappings().first()
                counter.reset()
                result = StoredResultIntegrityValidator().validate(
                    connection,
                    assessment=row,
                    vulnerability_id=row["vulnerability_id"],
                    inventory_snapshot_id=row["inventory_snapshot_id"],
                    check_snapshot_currency=True,
                )
                assert result.valid is True
                assert counter.writes == 0
                assert counter.reads <= VALIDATOR_READS_MAX
                assert counter.max_template_repeats() <= VALIDATOR_REPEAT_MAX
            finally:
                connection.rollback()
    finally:
        engine.dispose()


def test_shadow_validation_query_count_bounds(tmp_path):
    engine, _data, _persisted = _setup_integrity(
        tmp_path, "queries-shadow.sqlite3"
    )
    try:
        counter = QueryCounter().attach(engine)
        with engine.connect() as connection:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    select(Assessment.__table__).order_by(Assessment.__table__.c.id)
                ).mappings().first()
                counter.reset()
                result = ShadowAssessmentValidator().validate(
                    connection,
                    vulnerability_id=row["vulnerability_id"],
                    inventory_snapshot_id=row["inventory_snapshot_id"],
                )
                assert result.decision == SHADOW_DECISION_SKIP_UNCHANGED
                assert counter.writes == 0
                assert counter.reads <= SHADOW_READS_MAX
                assert counter.max_template_repeats() <= SHADOW_REPEAT_MAX
            finally:
                connection.rollback()
    finally:
        engine.dispose()
