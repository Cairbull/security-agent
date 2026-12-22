"""Integration tests for the shared stored-result and receipt integrity validator.

The validator classifies every outcome as a verdict (valid/invalid with closed
reason codes) or an operational failure (StoredResultIntegrityError). These
tests construct each class against temporary databases with a real persisted
Assessment and receipt, then corrupt one dimension at a time on disposable
databases.
"""

from contextlib import contextmanager
from datetime import datetime, timezone

import pytest
from sqlalchemy import select, text

from security_agent.assessment.dto import (
    AssessmentData,
    AssessmentDraft,
    AssessmentEvidenceDraft,
    InventoryComponentInputDraft,
)
from security_agent import __version__
from security_agent.assessment.production_policy import PRODUCTION_POLICY_VERSION
from security_agent.assessment.stored_result_integrity import (
    REASON_ASSESSMENT_SCOPE_MISMATCH,
    REASON_DISTRIBUTION_GUARD_REJECTED,
    REASON_ENGINE_VERSION_INCOMPATIBLE,
    REASON_FINGERPRINT_SCHEME_INVALID,
    REASON_GUARD_TRACE_INCONSISTENT,
    REASON_POLICY_VERSION_INCOMPATIBLE,
    REASON_RECEIPT_MANIFEST_DIGEST_MISMATCH,
    REASON_RECEIPT_MANIFEST_INVALID,
    REASON_RECEIPT_MISSING,
    REASON_RECEIPT_OWNER_VERSIONS_INVALID,
    REASON_RECEIPT_SCHEMA_UNSUPPORTED,
    REASON_RECEIPT_SCOPE_MISMATCH,
    REASON_RECEIPT_SEMANTICS_STALE,
    REASON_RECEIPT_STATE_CHANGED,
    REASON_SNAPSHOT_NOT_CURRENT,
    REASON_STATUS_REASON_INVALID,
    StoredResultIntegrityError,
    StoredResultIntegrityValidator,
)
from security_agent.assessment_notification_integration import (
    AssessmentNotificationIntegration,
)
from security_agent.db import create_sqlite_engine
from security_agent.vulnerability.models import Assessment


NOW = "2026-01-02T03:04:05.123456Z"
EVALUATED_AT = datetime(2026, 2, 3, 4, 5, 6, 123456, tzinfo=timezone.utc)
CHANNEL = "telegram"


@contextmanager
def _write(engine, *, commit=True):
    connection = engine.connect()
    connection.exec_driver_sql("BEGIN IMMEDIATE")
    try:
        yield connection
        if commit:
            connection.commit()
        else:
            connection.rollback()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def _setup(tmp_path, name):
    from security_agent.migration_runner import upgrade_database

    database = tmp_path / name
    upgrade_database(database)
    engine = create_sqlite_engine(database)
    with engine.begin() as connection:
        snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "SELECT id, 703, :now FROM inventory_asset WHERE asset_key = 'default' "
                "RETURNING id"
            ),
            {"now": NOW},
        ).scalar_one()
        component_id = connection.execute(
            text(
                "INSERT INTO inventory_component "
                "(snapshot_id, component_type, presence_state, package_name, package_id, "
                "package_version, installation_source, source_type, source_reference) "
                "VALUES (:snapshot, 'nginx', 'present', 'nginx', 'nginx', '1.2.3', "
                "'apt', 'manual_test', 'test://inventory') RETURNING id"
            ),
            {"snapshot": snapshot_id},
        ).scalar_one()
        os_component_id = connection.execute(
            text(
                "INSERT INTO inventory_component "
                "(snapshot_id, component_type, presence_state, distribution_name, "
                "distribution_version, source_type, source_reference) "
                "VALUES (:snapshot, 'operating_system', 'present', 'Ubuntu', '26.04', "
                "'manual_test', 'test://inventory') RETURNING id"
            ),
            {"snapshot": snapshot_id},
        ).scalar_one()
        connection.execute(
            text(
                "INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) "
                "VALUES (:snapshot, :now)"
            ),
            {"snapshot": snapshot_id, "now": NOW},
        )
        vulnerability_id = connection.execute(
            text(
                "INSERT INTO vulnerability (created_at, updated_at) "
                "VALUES (:now, :now) RETURNING id"
            ),
            {"now": NOW},
        ).scalar_one()
    data = {
        "snapshot_id": snapshot_id,
        "component_id": component_id,
        "os_component_id": os_component_id,
        "vulnerability_id": vulnerability_id,
    }

    draft = _draft(data)
    with _write(engine) as connection:
        persisted = AssessmentNotificationIntegration().persist(
            connection, draft, channel=CHANNEL
        )
    return engine, data, persisted


def _draft(data, *, status="affected", reason_code=None, summary=None, trace=None):
    default_reasons = {
        "affected": ("component_affected", "At least one component is affected."),
        "needs_review": (
            "component_needs_review",
            "At least one component needs review.",
        ),
        "not_affected": (
            "all_components_not_affected",
            "All evaluated components are not affected.",
        ),
        "unknown": ("component_unknown", "At least one component has an unknown result."),
    }
    default_reason, default_summary = default_reasons[status]
    assessment = AssessmentData(
        vulnerability_id=data["vulnerability_id"],
        inventory_snapshot_id=data["snapshot_id"],
        status=status,
        policy_version=PRODUCTION_POLICY_VERSION,
        engine_version=__version__,
        engine_build_ref=None,
        decision_trace=trace if trace is not None else _guard_trace(status),
        reason_code=reason_code if reason_code is not None else default_reason,
        summary=summary if summary is not None else default_summary,
        supersedes_assessment_id=None,
        evaluated_at=EVALUATED_AT,
    )
    inputs = (
        InventoryComponentInputDraft(
            "nginx",
            "Current sealed inventory component.",
            data["component_id"],
        ),
    )
    evidence = (
        AssessmentEvidenceDraft(
            "nginx",
            "inventory_state",
            "supports_affected",
            "The installed version is recorded in the sealed inventory snapshot.",
        ),
    )
    return AssessmentDraft(assessment, inputs, evidence)


def _guard_trace(status):
    applied = False
    return {
        "guard": {
            "applied": applied,
            "reason_code": None,
            "excluded_claims": 0,
            "original_status": status,
            "final_status": status,
        }
    }


def _validate(engine, *, check_currency=False, vulnerability_id=None, snapshot_id=None):
    with engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            row = connection.execute(
                select(Assessment.__table__).order_by(Assessment.__table__.c.id)
            ).mappings().first()
            result = StoredResultIntegrityValidator().validate(
                connection,
                assessment=row,
                vulnerability_id=(
                    vulnerability_id
                    if vulnerability_id is not None
                    else row["vulnerability_id"]
                ),
                inventory_snapshot_id=(
                    snapshot_id
                    if snapshot_id is not None
                    else row["inventory_snapshot_id"]
                ),
                check_snapshot_currency=check_currency,
            )
            connection.rollback()
            return result
        except BaseException:
            connection.rollback()
            raise


def _assessments(engine):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT * FROM assessment ORDER BY id")
        ).mappings().all()


# ---------------------------------------------------------------------------
# Valid state.
# ---------------------------------------------------------------------------


def test_valid_stored_result_and_receipt(tmp_path):
    engine, data, persisted = _setup(tmp_path, "integrity-valid.sqlite3")
    try:
        result = _validate(engine)
        assert result.valid is True
        assert result.reasons == ()
        assert result.receipt_id is not None
        assert result.receipt_manifest_digest is not None
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Verdict-invalid dimensions.
# ---------------------------------------------------------------------------


def test_illegal_status_reason_pair_is_invalid(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-pair.sqlite3")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("DROP TRIGGER assessment_no_update")
            connection.execute(
                text("UPDATE assessment SET reason_code = 'not_a_real_reason'")
            )
        result = _validate(engine)
        assert result.valid is False
        assert REASON_STATUS_REASON_INVALID in result.reasons
    finally:
        engine.dispose()


def test_guard_trace_inconsistency_is_invalid(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-guard.sqlite3")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("DROP TRIGGER assessment_no_update")
            # The persisted verdict says affected but the trace claims the
            # guard was applied.
            connection.execute(
                text(
                    "UPDATE assessment SET decision_trace = :trace"
                ),
                {
                    "trace": (
                        '{"guard": {"applied": true, "reason_code": '
                        '"product_scope_excluded_claims", "excluded_claims": 2, '
                        '"original_status": "not_affected", "final_status": "unknown"}}'
                    )
                },
            )
        result = _validate(engine)
        assert result.valid is False
        assert REASON_GUARD_TRACE_INCONSISTENT in result.reasons
    finally:
        engine.dispose()


def test_policy_and_engine_incompatibility_is_invalid(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-policy.sqlite3")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("DROP TRIGGER assessment_no_update")
            connection.execute(
                text(
                    "UPDATE assessment SET policy_version = 'other-policy', "
                    "engine_version = 'other-engine'"
                )
            )
        result = _validate(engine)
        assert result.valid is False
        assert REASON_POLICY_VERSION_INCOMPATIBLE in result.reasons
        assert REASON_ENGINE_VERSION_INCOMPATIBLE in result.reasons
    finally:
        engine.dispose()


def test_fingerprint_scheme_incompatibility_is_invalid(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-fingerprint.sqlite3")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("DROP TRIGGER assessment_no_update")
            connection.execute(
                text("UPDATE assessment SET fingerprint_scheme = 'other-scheme'")
            )
        result = _validate(engine)
        assert result.valid is False
        assert REASON_FINGERPRINT_SCHEME_INVALID in result.reasons
    finally:
        engine.dispose()


def test_scope_mismatch_is_invalid(tmp_path):
    engine, data, persisted = _setup(tmp_path, "integrity-scope.sqlite3")
    try:
        # Validate against another vulnerability's scope.
        with engine.begin() as connection:
            other_vulnerability = connection.execute(
                text(
                    "INSERT INTO vulnerability (created_at, updated_at) "
                    "VALUES (:now, :now) RETURNING id"
                ),
                {"now": NOW},
            ).scalar_one()
        result = _validate(
            engine, vulnerability_id=other_vulnerability
        )
        assert result.valid is False
        assert REASON_ASSESSMENT_SCOPE_MISMATCH in result.reasons
    finally:
        engine.dispose()


def test_missing_receipt_is_invalid(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-no-receipt.sqlite3")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_delete"
            )
            connection.execute(text("DELETE FROM assessment_state_receipt"))
        result = _validate(engine)
        assert result.valid is False
        assert REASON_RECEIPT_MISSING in result.reasons
        assert result.receipt_id is None
    finally:
        engine.dispose()


def test_stale_semantics_is_invalid(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-stale.sqlite3")
    try:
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
        result = _validate(engine)
        assert result.valid is False
        assert REASON_RECEIPT_SEMANTICS_STALE in result.reasons
    finally:
        engine.dispose()


def test_malformed_manifest_is_invalid(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-manifest.sqlite3")
    try:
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
        result = _validate(engine)
        assert result.valid is False
        assert REASON_RECEIPT_MANIFEST_INVALID in result.reasons
    finally:
        engine.dispose()


def test_unsupported_distribution_is_invalid(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-dist.sqlite3")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER inventory_component_no_update"
            )
            connection.execute(
                text(
                    "UPDATE inventory_component SET distribution_name = 'Debian' "
                    "WHERE component_type = 'operating_system'"
                )
            )
        result = _validate(engine)
        assert result.valid is False
        assert REASON_DISTRIBUTION_GUARD_REJECTED in result.reasons
    finally:
        engine.dispose()


def test_newer_sealed_snapshot_fails_the_currency_check(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-currency.sqlite3")
    try:
        # Without the currency check the same state stays valid.
        assert _validate(engine, check_currency=False).valid is True

        with engine.begin() as connection:
            new_snapshot = connection.execute(
                text(
                    "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                    "SELECT id, 704, :now FROM inventory_asset WHERE asset_key = 'default' "
                    "RETURNING id"
                ),
                {"now": NOW},
            ).scalar_one()
            connection.execute(
                text(
                    "INSERT INTO inventory_component "
                    "(snapshot_id, component_type, presence_state, distribution_name, "
                    "distribution_version, source_type, source_reference) "
                    "VALUES (:snapshot, 'operating_system', 'present', 'Ubuntu', '26.04', "
                    "'manual_test', 'test://inventory')"
                ),
                {"snapshot": new_snapshot},
            )
            connection.execute(
                text(
                    "INSERT INTO inventory_component "
                    "(snapshot_id, component_type, presence_state, package_name, package_id, "
                    "package_version, installation_source, source_type, source_reference) "
                    "VALUES (:snapshot, 'nginx', 'present', 'nginx', 'nginx', '1.2.3', "
                    "'apt', 'manual_test', 'test://inventory')"
                ),
                {"snapshot": new_snapshot},
            )
            connection.execute(
                text(
                    "INSERT INTO inventory_snapshot_seal (snapshot_id, sealed_at) "
                    "VALUES (:snapshot, :now)"
                ),
                {"snapshot": new_snapshot, "now": NOW},
            )

        result = _validate(engine, check_currency=True)
        assert result.valid is False
        assert REASON_SNAPSHOT_NOT_CURRENT in result.reasons
    finally:
        engine.dispose()


def test_multiple_defects_report_reasons_in_stable_order(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-order.sqlite3")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("DROP TRIGGER assessment_no_update")
            connection.exec_driver_sql(
                "DROP TRIGGER assessment_state_receipt_no_update"
            )
            connection.execute(
                text(
                    "UPDATE assessment SET status = 'affected', "
                    "reason_code = 'not_a_real_reason', "
                    "policy_version = 'other-policy', "
                    "engine_version = 'other-engine', "
                    "fingerprint_scheme = 'other-scheme', "
                    "decision_trace = :trace"
                ),
                {
                    "trace": (
                        '{"guard": {"applied": true, "reason_code": '
                        '"product_scope_excluded_claims", "excluded_claims": 2, '
                        '"original_status": "not_affected", "final_status": "unknown"}}'
                    )
                },
            )
            manifest = (
                '{"inventory_snapshot_id": %d, '
                '"owners": [{"owner_type": "vulnerability"}], '
                '"scheme": "other-scheme", "vulnerability_id": 999999}'
                % data["snapshot_id"]
            )
            connection.execute(
                text(
                    "UPDATE assessment_state_receipt SET "
                    "schema_version = 'other-schema', "
                    "semantics_digest = :semantics, "
                    "manifest_json = :manifest, "
                    "manifest_digest = :digest"
                ),
                {
                    "semantics": "0" * 64,
                    "manifest": manifest,
                    "digest": "f" * 64,
                },
            )
        result = _validate(engine)
        assert result.valid is False
        assert result.reasons == (
            REASON_STATUS_REASON_INVALID,
            REASON_POLICY_VERSION_INCOMPATIBLE,
            REASON_ENGINE_VERSION_INCOMPATIBLE,
            REASON_FINGERPRINT_SCHEME_INVALID,
                    REASON_GUARD_TRACE_INCONSISTENT,
            REASON_RECEIPT_SCHEMA_UNSUPPORTED,
            REASON_RECEIPT_MANIFEST_INVALID,
            REASON_RECEIPT_SCOPE_MISMATCH,
            REASON_RECEIPT_OWNER_VERSIONS_INVALID,
            REASON_RECEIPT_MANIFEST_DIGEST_MISMATCH,
            REASON_RECEIPT_STATE_CHANGED,
            REASON_RECEIPT_SEMANTICS_STALE,
        )
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Operational failures: never verdicts, never successors.
# ---------------------------------------------------------------------------


def test_missing_owner_version_rows_is_operational(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-no-versions.sqlite3")
    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM assessment_state_version "
                    "WHERE owner_type = 'vulnerability'"
                )
            )
        with pytest.raises(StoredResultIntegrityError):
            _validate(engine)
    finally:
        engine.dispose()


def test_missing_operating_system_component_is_operational(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-no-os.sqlite3")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "DROP TRIGGER inventory_component_no_delete"
            )
            connection.execute(
                text(
                    "DELETE FROM inventory_component "
                    "WHERE component_type = 'operating_system'"
                )
            )
        with pytest.raises(StoredResultIntegrityError):
            _validate(engine)
    finally:
        engine.dispose()


def test_validation_requires_an_active_transaction(tmp_path):
    engine, data, _ = _setup(tmp_path, "integrity-no-txn.sqlite3")
    try:
        with engine.connect() as connection:
            row = connection.execute(
                select(Assessment.__table__)
            ).mappings().first()
            with pytest.raises(StoredResultIntegrityError):
                StoredResultIntegrityValidator().validate(
                    connection,
                    assessment=row,
                    vulnerability_id=row["vulnerability_id"],
                    inventory_snapshot_id=row["inventory_snapshot_id"],
                )
    finally:
        engine.dispose()


__all__ = []