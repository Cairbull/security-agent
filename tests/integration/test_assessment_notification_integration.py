from contextlib import contextmanager
from datetime import datetime, timezone

import pytest
from sqlalchemy import text

from security_agent.assessment.dto import (
    AssessmentData,
    AssessmentDraft,
    AssessmentEvidenceDraft,
    InventoryComponentInputDraft,
)
from dataclasses import replace

from security_agent.assessment.exceptions import (
    AssessmentIntegrityError,
    AssessmentTransactionError,
)
from security_agent.assessment.fingerprint import AssessmentFingerprintService
from security_agent.assessment.hashing import InputContentHasher
from security_agent.assessment_notification_integration import (
    AssessmentNotificationIntegration,
)
from security_agent.notifications.payload import (
    notification_event_from_payload,
    notification_event_to_payload,
)
from security_agent.outbox.exceptions import OutboxContentConflictError
from security_agent.outbox.store import OutboxStore


NOW = "2026-01-02T03:04:05.123456Z"
EVALUATED_AT = datetime(2026, 2, 3, 4, 5, 6, 123456, tzinfo=timezone.utc)
SNAPSHOT_AT = "2026-01-02T03:04:05.000000Z"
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


def _seed(engine):
    with engine.begin() as connection:
        snapshot_id = connection.execute(
            text(
                "INSERT INTO inventory_snapshot (asset_id, revision, created_at) "
                "SELECT id, 701, :now FROM inventory_asset WHERE asset_key = 'default' "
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
    return {
        "snapshot_id": snapshot_id,
        "component_id": component_id,
        "vulnerability_id": vulnerability_id,
    }


def _draft(data, *, status):
    reasons = {
        "affected": ("component_affected", "At least one component is affected."),
        "needs_review": ("component_needs_review", "At least one component needs review."),
        "not_affected": ("all_components_not_affected", "All evaluated components are not affected."),
        "unknown": ("component_unknown", "At least one component has an unknown result."),
    }
    reason_code, summary = reasons[status]
    assessment = AssessmentData(
        vulnerability_id=data["vulnerability_id"],
        inventory_snapshot_id=data["snapshot_id"],
        status=status,
        policy_version="policy-v1",
        engine_version="engine-v1",
        engine_build_ref=None,
        decision_trace={"rules": []},
        reason_code=reason_code,
        summary=summary,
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
            "supports_affected" if status == "affected" else "insufficient",
            "The installed version is recorded in the sealed inventory snapshot.",
        ),
    )
    return AssessmentDraft(assessment, inputs, evidence)


def _count(engine, table):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT COUNT(*) FROM {}".format(table))
        ).scalar_one()


def _persist_status(engine, *, status, **metadata):
    data = _seed(engine)
    integration = AssessmentNotificationIntegration()
    with _write(engine) as connection:
        return integration.persist(
            connection,
            _draft(data, status=status),
            channel=CHANNEL,
            **metadata,
        )


def test_affected_persists_assessment_and_one_outbox_record(inventory_engine):
    result = _persist_status(inventory_engine, status="affected")

    assert result.notification_requested is True
    assert result.event is not None
    assert result.outbox_message is not None
    assert result.event.status.value == "affected"
    assert result.outbox_message.event_key == result.event.event_key
    assert result.outbox_message.event_type == result.event.event_type
    assert result.outbox_message.channel == CHANNEL
    assert _count(inventory_engine, "assessment") == 1
    assert _count(inventory_engine, "outbox_message") == 1


def test_needs_review_persists_assessment_and_one_outbox_record(inventory_engine):
    result = _persist_status(inventory_engine, status="needs_review")

    assert result.notification_requested is True
    assert result.event is not None
    assert result.outbox_message is not None
    assert result.event.status.value == "needs_review"
    assert _count(inventory_engine, "assessment") == 1
    assert _count(inventory_engine, "outbox_message") == 1


@pytest.mark.parametrize("status", ["not_affected", "unknown"])
def test_non_notifiable_status_persists_assessment_without_outbox(
    inventory_engine, status
):
    result = _persist_status(inventory_engine, status=status)

    assert result.notification_requested is False
    assert result.event is None
    assert result.outbox_message is None
    assert _count(inventory_engine, "assessment") == 1
    assert _count(inventory_engine, "outbox_message") == 0


def test_payload_roundtrip_preserves_generated_event(inventory_engine):
    result = _persist_status(inventory_engine, status="affected")
    assert result.event is not None

    payload = notification_event_to_payload(result.event)
    restored = notification_event_from_payload(result.outbox_message.payload_json)

    assert result.outbox_message.payload_json == payload
    assert restored == result.event


def test_optional_metadata_is_passed_through(inventory_engine):
    result = _persist_status(
        inventory_engine,
        status="affected",
        cve_id="CVE-2026-50100",
        source="nvd",
        inventory_snapshot_at=SNAPSHOT_AT,
    )

    assert result.event is not None
    assert result.event.cve_id == "CVE-2026-50100"
    assert result.event.source == "nvd"
    assert result.event.inventory_snapshot_at == SNAPSHOT_AT
    assert result.outbox_message.payload_json["cve_id"] == "CVE-2026-50100"
    assert result.outbox_message.payload_json["source"] == "nvd"
    assert result.outbox_message.payload_json["inventory_snapshot_at"] == SNAPSHOT_AT


def test_missing_physical_transaction_is_rejected_without_writes(inventory_engine):
    data = _seed(inventory_engine)
    integration = AssessmentNotificationIntegration()

    with inventory_engine.connect() as connection:
        with pytest.raises(AssessmentTransactionError):
            integration.persist(
                connection,
                _draft(data, status="affected"),
                channel=CHANNEL,
            )

    assert _count(inventory_engine, "assessment") == 0
    assert _count(inventory_engine, "outbox_message") == 0


def test_outbox_failure_and_caller_rollback_leave_no_rows(inventory_engine):
    class FailingOutboxStore:
        def append(self, *args, **kwargs):
            raise RuntimeError("outbox append failed")

    data = _seed(inventory_engine)
    integration = AssessmentNotificationIntegration(outbox_store=FailingOutboxStore())

    with _write(inventory_engine, commit=False) as connection:
        with pytest.raises(RuntimeError, match="outbox append failed"):
            integration.persist(
                connection,
                _draft(data, status="affected"),
                channel=CHANNEL,
            )

    assert _count(inventory_engine, "assessment") == 0
    assert _count(inventory_engine, "outbox_message") == 0


def test_repeating_full_persistence_rejects_existing_root(inventory_engine):
    data = _seed(inventory_engine)
    integration = AssessmentNotificationIntegration()
    draft = _draft(data, status="affected")

    with _write(inventory_engine) as connection:
        integration.persist(connection, draft, channel=CHANNEL)

    with _write(inventory_engine, commit=False) as connection:
        with pytest.raises(AssessmentIntegrityError):
            integration.persist(connection, draft, channel=CHANNEL)

    assert _count(inventory_engine, "assessment") == 1
    assert _count(inventory_engine, "outbox_message") == 1


def test_outbox_append_idempotency_remains_unchanged(inventory_engine):
    store = OutboxStore()

    with _write(inventory_engine) as connection:
        first = store.append(
            connection,
            event_key="assessment-notification:test",
            event_type="INFRASTRUCTURE_AFFECTED",
            channel=CHANNEL,
            payload_json={"first": True},
        )
        second = store.append(
            connection,
            event_key="assessment-notification:test",
            event_type="INFRASTRUCTURE_AFFECTED",
            channel=CHANNEL,
            payload_json={"first": True},
        )

    assert second.id == first.id
    assert second.payload_json == {"first": True}
    assert _count(inventory_engine, "outbox_message") == 1


def test_outbox_append_different_content_under_the_same_key_rolls_back(
    inventory_engine,
):
    # An existing key with different content is an integrity conflict, never
    # a silent success: the whole caller transaction rolls back.
    store = OutboxStore()

    with pytest.raises(OutboxContentConflictError):
        with _write(inventory_engine) as connection:
            store.append(
                connection,
                event_key="assessment-notification:test",
                event_type="INFRASTRUCTURE_AFFECTED",
                channel=CHANNEL,
                payload_json={"first": True},
            )
            store.append(
                connection,
                event_key="assessment-notification:test",
                event_type="INFRASTRUCTURE_AFFECTED",
                channel=CHANNEL,
                payload_json={"second": True},
            )

    assert _count(inventory_engine, "outbox_message") == 0

def test_prepared_fingerprint_is_forwarded_and_reused(inventory_engine, monkeypatch):
    data = _seed(inventory_engine)
    draft = _draft(data, status="affected")
    integration = AssessmentNotificationIntegration()

    with _write(inventory_engine) as connection:
        prepared = AssessmentFingerprintService().prepare_for_draft(
            connection, draft, InputContentHasher()
        )

        def _explode(*args, **kwargs):
            raise AssertionError("integration persistence must reuse prepared hashes")

        monkeypatch.setattr(
            AssessmentFingerprintService, "compute_for_draft", _explode
        )
        result = integration.persist(
            connection,
            draft,
            channel=CHANNEL,
            prepared_fingerprint=prepared,
        )
        assert result.assessment.input_fingerprint == prepared.fingerprint
        assert result.notification_requested is True

    assert _count(inventory_engine, "assessment") == 1
    assert _count(inventory_engine, "outbox_message") == 1


def test_invalid_prepared_fingerprint_is_rejected_before_assessment_or_outbox_write(
    inventory_engine,
):
    data = _seed(inventory_engine)
    draft = _draft(data, status="affected")
    integration = AssessmentNotificationIntegration()
    connection = inventory_engine.connect()
    connection.exec_driver_sql("BEGIN IMMEDIATE")
    try:
        prepared = AssessmentFingerprintService().prepare_for_draft(
            connection, draft, InputContentHasher()
        )
        tampered = replace(prepared, fingerprint="0" * 64)
        root_transaction = connection.get_transaction()
        with pytest.raises(AssessmentIntegrityError):
            integration.persist(
                connection,
                draft,
                channel=CHANNEL,
                prepared_fingerprint=tampered,
            )
        assert connection.in_transaction()
        assert connection.connection.driver_connection.in_transaction
        assert connection.get_transaction() is root_transaction
        assert _count(inventory_engine, "assessment") == 0
        assert _count(inventory_engine, "assessment_input") == 0
        assert _count(inventory_engine, "assessment_evidence") == 0
        assert _count(inventory_engine, "assessment_state_receipt") == 0
        assert _count(inventory_engine, "outbox_message") == 0
        connection.rollback()
    finally:
        connection.close()
