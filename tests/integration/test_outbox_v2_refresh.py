"""Integration tests for the Outbox v2 identity and refresh scenarios.

Scenario A (equivalent refresh): the successor Assessment and receipt commit
without an Outbox append; a delivered notification is never recreated when
its row is absent and missing history is never repaired.

Scenario B (changed reason or summary with unchanged status/fingerprint): a
new v2 event is appended; old v1/v2 events never suppress changed content.

Scenario C (changed status): a new notifiable status creates a new event, a
non-notifiable status creates none, and previous pending events are never
cancelled or mutated.

The Outbox reflects events as they existed at their creation time: it does
not guarantee that a delivered notification corresponds to the latest
Assessment.
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from security_agent.assessment.dto import (
    AssessmentData,
    AssessmentDraft,
    AssessmentEvidenceDraft,
    InventoryComponentInputDraft,
)
from security_agent.assessment_notification_integration import (
    AssessmentNotificationIntegration,
)
from security_agent.events.notification import EVENT_TYPE
from security_agent.events.notification_identity import (
    build_event_key_v2,
    notification_content_digest,
)
from security_agent.notifications.payload import (
    notification_event_from_payload,
    notification_event_to_payload,
)
from security_agent.outbox.exceptions import OutboxContentConflictError
from security_agent.outbox.store import OutboxStore


NOW = "2026-01-02T03:04:05.123456Z"
CHANNEL = "telegram"
CVE_ID = "CVE-2026-93400"
SOURCE = "ubuntu_oval_cve_resolute"
SNAPSHOT_AT = "2026-01-02T03:04:05.000000Z"


def _base_time():
    return datetime(2026, 2, 3, 4, 5, 6, 123456, tzinfo=timezone.utc)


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
                "SELECT id, 702, :now FROM inventory_asset WHERE asset_key = 'default' "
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


def _draft(data, *, status, reason_code=None, summary=None, supersedes=None, evaluated_at=None):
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
        policy_version="policy-v1",
        engine_version="engine-v1",
        engine_build_ref=None,
        decision_trace={"rules": []},
        reason_code=reason_code or default_reason,
        summary=summary or default_summary,
        supersedes_assessment_id=supersedes,
        evaluated_at=evaluated_at or _base_time(),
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


def _messages(engine):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT id, event_key, event_type, status, attempts "
                "FROM outbox_message ORDER BY id"
            )
        ).mappings().all()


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


def _persist(engine, draft):
    integration = AssessmentNotificationIntegration()
    with _write(engine) as connection:
        return integration.persist(
            connection,
            draft,
            channel=CHANNEL,
            cve_id=CVE_ID,
            source=SOURCE,
            inventory_snapshot_at=SNAPSHOT_AT,
        )


def _expected_v2_key(data, *, status, reason_code, summary, fingerprint):
    digest = notification_content_digest(
        event_type=EVENT_TYPE,
        vulnerability_id=data["vulnerability_id"],
        inventory_snapshot_id=data["snapshot_id"],
        status=status,
        reason_code=reason_code,
        summary=summary,
        input_fingerprint=fingerprint,
        cve_id=CVE_ID,
        source=SOURCE,
        inventory_snapshot_at=SNAPSHOT_AT,
    )
    return build_event_key_v2(
        vulnerability_id=data["vulnerability_id"],
        inventory_snapshot_id=data["snapshot_id"],
        content_digest=digest,
    )


# ---------------------------------------------------------------------------
# Scenario A: equivalent refresh.
# ---------------------------------------------------------------------------


def test_equivalent_refresh_commits_assessment_and_receipt_without_outbox(inventory_engine):
    data = _seed(inventory_engine)

    root = _persist(
        inventory_engine, _draft(data, status="affected")
    )
    assert root.notification_requested is True
    assert root.outbox_message is not None
    root_key = root.outbox_message.event_key
    assert root_key.startswith("assessment-notification:v2:")

    fingerprint = root.assessment.input_fingerprint
    successor = _persist(
        inventory_engine,
        _draft(
            data,
            status="affected",
            supersedes=root.assessment.assessment_id,
            evaluated_at=_base_time() + timedelta(minutes=5),
        ),
    )
    # Equivalent content: the successor commits without any Outbox append.
    assert successor.notification_suppressed is True
    assert successor.notification_requested is False
    assert successor.event is None
    assert successor.outbox_message is None
    assert successor.assessment.input_fingerprint == fingerprint

    counts = _counts(inventory_engine)
    assert counts["assessment"] == 2
    assert counts["receipt"] == 2
    assert counts["outbox"] == 1

    # The existing pending event is unchanged and still deliverable.
    messages = _messages(inventory_engine)
    assert len(messages) == 1
    assert messages[0]["event_key"] == root_key
    assert messages[0]["status"] == "pending"
    assert messages[0]["attempts"] == 0


def test_equivalent_refresh_does_not_recreate_a_missing_row(inventory_engine):
    data = _seed(inventory_engine)

    root = _persist(inventory_engine, _draft(data, status="affected"))
    assert root.outbox_message is not None

    # Remove the delivered/pending row: the system must not repair history.
    with inventory_engine.begin() as connection:
        connection.execute(text("DELETE FROM outbox_message"))

    successor = _persist(
        inventory_engine,
        _draft(
            data,
            status="affected",
            supersedes=root.assessment.assessment_id,
            evaluated_at=_base_time() + timedelta(minutes=5),
        ),
    )
    assert successor.notification_suppressed is True
    assert successor.outbox_message is None
    # No row is recreated for the historically missing notification.
    assert _counts(inventory_engine)["outbox"] == 0


def test_equivalent_refresh_does_not_recreate_a_delivered_notification(
    inventory_engine,
):
    data = _seed(inventory_engine)

    root = _persist(inventory_engine, _draft(data, status="affected"))
    message_id = root.outbox_message.id
    # Make the pending message due, then claim and deliver it.
    with inventory_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE outbox_message SET next_attempt_at = :past WHERE id = :id"
            ),
            {"past": "2020-01-01T00:00:00.000000Z", "id": message_id},
        )
    with _write(inventory_engine) as connection:
        store = OutboxStore()
        store.claim_due(connection, now=NOW, limit=10)
        store.mark_delivered(connection, message_id, external_id="tg-1")

    successor = _persist(
        inventory_engine,
        _draft(
            data,
            status="affected",
            supersedes=root.assessment.assessment_id,
            evaluated_at=_base_time() + timedelta(minutes=5),
        ),
    )
    assert successor.notification_suppressed is True

    messages = _messages(inventory_engine)
    assert len(messages) == 1
    assert messages[0]["status"] == "delivered"
    # Delivery state is never overwritten by the Assessment path.
    with inventory_engine.connect() as connection:
        stored = store.get_by_id(connection, message_id)
    assert stored.status == "delivered"
    assert stored.external_id == "tg-1"


# ---------------------------------------------------------------------------
# Scenario B: changed reason or summary with unchanged status/fingerprint.
# ---------------------------------------------------------------------------


def test_changed_summary_appends_a_new_v2_event(inventory_engine):
    data = _seed(inventory_engine)

    root = _persist(inventory_engine, _draft(data, status="affected"))
    root_fingerprint = root.assessment.input_fingerprint

    changed = _persist(
        inventory_engine,
        _draft(
            data,
            status="affected",
            summary="At least one component is affected after a revision update.",
            supersedes=root.assessment.assessment_id,
            evaluated_at=_base_time() + timedelta(minutes=5),
        ),
    )
    # Changed content is never suppressed by the old event.
    assert changed.notification_suppressed is False
    assert changed.notification_requested is True

    messages = _messages(inventory_engine)
    assert len(messages) == 2
    assert messages[1]["status"] == "pending"
    expected_key = _expected_v2_key(
        data,
        status="affected",
        reason_code="component_affected",
        summary="At least one component is affected after a revision update.",
        fingerprint=root_fingerprint,
    )
    assert messages[1]["event_key"] == expected_key
    # The old event is never cancelled or mutated.
    assert messages[0]["event_key"] != expected_key
    assert messages[0]["status"] == "pending"


def test_changed_status_between_notifiable_verdicts_appends_a_new_event(
    inventory_engine,
):
    # needs_review -> affected: both notifiable, the identity changes with
    # the status, so a new v2 event is appended next to the old one.
    data = _seed(inventory_engine)

    root = _persist(inventory_engine, _draft(data, status="needs_review"))
    changed = _persist(
        inventory_engine,
        _draft(
            data,
            status="affected",
            supersedes=root.assessment.assessment_id,
            evaluated_at=_base_time() + timedelta(minutes=5),
        ),
    )
    assert changed.notification_requested is True
    assert len(_messages(inventory_engine)) == 2


# ---------------------------------------------------------------------------
# Scenario C: changed status.
# ---------------------------------------------------------------------------


def test_changed_status_to_notifiable_creates_a_new_event(inventory_engine):
    data = _seed(inventory_engine)

    root = _persist(inventory_engine, _draft(data, status="affected"))
    changed = _persist(
        inventory_engine,
        _draft(
            data,
            status="needs_review",
            supersedes=root.assessment.assessment_id,
            evaluated_at=_base_time() + timedelta(minutes=5),
        ),
    )
    assert changed.notification_requested is True
    messages = _messages(inventory_engine)
    assert len(messages) == 2
    assert messages[0]["status"] == "pending"
    assert messages[1]["status"] == "pending"


def test_affected_to_unknown_transition_creates_no_event_and_keeps_pending(
    inventory_engine,
):
    # Required transition coverage: 'affected' -> 'unknown' is non-notifiable,
    # so no new event exists; the pre-existing pending notification remains
    # and could still be delivered even though the Assessment changed. The
    # Outbox reflects events as they existed at their creation time.
    data = _seed(inventory_engine)

    root = _persist(inventory_engine, _draft(data, status="affected"))
    assert root.notification_requested is True
    root_message_id = root.outbox_message.id

    successor = _persist(
        inventory_engine,
        _draft(
            data,
            status="unknown",
            supersedes=root.assessment.assessment_id,
            evaluated_at=_base_time() + timedelta(minutes=5),
        ),
    )
    # Non-notifiable: no event, no append, no mutation of the old row.
    assert successor.notification_requested is False
    assert successor.event is None
    assert successor.outbox_message is None

    counts = _counts(inventory_engine)
    assert counts["assessment"] == 2
    assert counts["receipt"] == 2
    assert counts["outbox"] == 1

    messages = _messages(inventory_engine)
    assert len(messages) == 1
    assert messages[0]["id"] == root_message_id
    assert messages[0]["status"] == "pending"


def test_needs_review_to_not_affected_creates_no_event(inventory_engine):
    data = _seed(inventory_engine)

    root = _persist(inventory_engine, _draft(data, status="needs_review"))
    successor = _persist(
        inventory_engine,
        _draft(
            data,
            status="not_affected",
            supersedes=root.assessment.assessment_id,
            evaluated_at=_base_time() + timedelta(minutes=5),
        ),
    )
    assert successor.notification_requested is False
    assert len(_messages(inventory_engine)) == 1


def test_unknown_to_affected_creates_a_new_event(inventory_engine):
    data = _seed(inventory_engine)

    root = _persist(inventory_engine, _draft(data, status="unknown"))
    assert root.notification_requested is False

    changed = _persist(
        inventory_engine,
        _draft(
            data,
            status="affected",
            supersedes=root.assessment.assessment_id,
            evaluated_at=_base_time() + timedelta(minutes=5),
        ),
    )
    assert changed.notification_requested is True
    assert len(_messages(inventory_engine)) == 1


# ---------------------------------------------------------------------------
# Conflict verification with notification payloads and v1 compatibility.
# ---------------------------------------------------------------------------


def test_same_key_equal_identity_is_idempotent_despite_evaluated_at(
    inventory_engine,
):
    data = _seed(inventory_engine)
    store = OutboxStore()

    root = _persist(inventory_engine, _draft(data, status="affected"))
    event = root.event
    payload_v1_style = notification_event_to_payload(event)
    # Same identity content, different evaluated_at: the identity digest is
    # unchanged, so the append is idempotent.
    shifted = dict(payload_v1_style)
    shifted["evaluated_at"] = "2027-01-01T00:00:00.000000Z"

    with _write(inventory_engine) as connection:
        repeated = store.append(
            connection,
            event_key=event.event_key,
            event_type=event.event_type,
            channel=CHANNEL,
            payload_json=shifted,
        )

    assert repeated.id == root.outbox_message.id
    assert repeated.status == "pending"
    assert _counts(inventory_engine)["outbox"] == 1


def test_same_key_different_identity_raises_conflict(inventory_engine):
    data = _seed(inventory_engine)
    store = OutboxStore()

    root = _persist(inventory_engine, _draft(data, status="affected"))
    # A payload whose identity differs from the one the key commits to can
    # only arise from a digest collision or tampering; verification fails
    # closed.
    forged_key = build_event_key_v2(
        vulnerability_id=data["vulnerability_id"],
        inventory_snapshot_id=data["snapshot_id"],
        content_digest="e" * 64,
    )
    forged_payload = notification_event_to_payload(root.event)

    with pytest.raises(OutboxContentConflictError):
        with _write(inventory_engine) as connection:
            # First store the forged identity under the forged key.
            store.append(
                connection,
                event_key=forged_key,
                event_type=EVENT_TYPE,
                channel=CHANNEL,
                payload_json=forged_payload,
            )
            # Then append different identity content under the same key.
            other_payload = notification_event_to_payload(
                _event_with_summary(root, "Different summary.")
            )
            store.append(
                connection,
                event_key=forged_key,
                event_type=EVENT_TYPE,
                channel=CHANNEL,
                payload_json=other_payload,
            )


def _event_with_summary(root, summary):
    from security_agent.events.notification import NotificationEvent

    return NotificationEvent(
        event_key=root.event.event_key,
        event_type=root.event.event_type,
        vulnerability_id=root.event.vulnerability_id,
        inventory_snapshot_id=root.event.inventory_snapshot_id,
        status=root.event.status,
        reason_code=root.event.reason_code,
        summary=summary,
        input_fingerprint=root.event.input_fingerprint,
        evaluated_at=root.event.evaluated_at,
        cve_id=root.event.cve_id,
        source=root.event.source,
        inventory_snapshot_at=root.event.inventory_snapshot_at,
    )


def test_v1_rows_remain_readable_and_deliverable(inventory_engine):
    data = _seed(inventory_engine)
    store = OutboxStore()

    # A pre-upgrade v1 row: readable, renderable and deliverable.
    from security_agent.assessment.status import AssessmentStatus

    legacy_payload = {
        "schema_version": 1,
        "event_key": "assessment-notification:v1:{}:{}:affected:{}".format(
            data["vulnerability_id"], data["snapshot_id"], "a" * 64
        ),
        "event_type": EVENT_TYPE,
        "vulnerability_id": data["vulnerability_id"],
        "inventory_snapshot_id": data["snapshot_id"],
        "status": "affected",
        "reason_code": "component_affected",
        "summary": "At least one component is affected.",
        "input_fingerprint": "a" * 64,
        "evaluated_at": "2026-01-02T03:04:05.123456Z",
        "cve_id": CVE_ID,
        "source": SOURCE,
        "inventory_snapshot_at": SNAPSHOT_AT,
    }
    with _write(inventory_engine) as connection:
        stored = store.append(
            connection,
            event_key=legacy_payload["event_key"],
            event_type=EVENT_TYPE,
            channel=CHANNEL,
            payload_json=legacy_payload,
        )

    event = notification_event_from_payload(stored.payload_json)
    assert event.event_key == legacy_payload["event_key"]
    assert event.status is AssessmentStatus.AFFECTED

    # The legacy row is never rewritten by a v2 write of equivalent content.
    root = _persist(inventory_engine, _draft(data, status="affected"))
    assert root.outbox_message.event_key.startswith("assessment-notification:v2:")
    with inventory_engine.connect() as connection:
        legacy = connection.execute(
            text("SELECT event_key FROM outbox_message ORDER BY id LIMIT 1")
        ).scalar_one()
    assert legacy == legacy_payload["event_key"]


# ---------------------------------------------------------------------------
# Atomicity: a required Outbox failure rolls back Assessment and receipt.
# ---------------------------------------------------------------------------


def test_required_outbox_failure_rolls_back_assessment_and_receipt(
    inventory_engine, monkeypatch
):
    data = _seed(inventory_engine)

    root = _persist(inventory_engine, _draft(data, status="affected"))
    assert _counts(inventory_engine)["assessment"] == 1

    def _explode(self, connection, **kwargs):
        raise OutboxContentConflictError("forced conflict")

    monkeypatch.setattr(OutboxStore, "append", _explode)

    integration = AssessmentNotificationIntegration()
    with pytest.raises(OutboxContentConflictError):
        with _write(inventory_engine, commit=False) as connection:
            integration.persist(
                connection,
                _draft(
                    data,
                    status="needs_review",
                    supersedes=root.assessment.assessment_id,
                    evaluated_at=_base_time() + timedelta(minutes=5),
                ),
                channel=CHANNEL,
                cve_id=CVE_ID,
                source=SOURCE,
                inventory_snapshot_at=SNAPSHOT_AT,
            )

    counts = _counts(inventory_engine)
    # No partial state: the failed successor left no Assessment or receipt.
    assert counts["assessment"] == 1
    assert counts["receipt"] == 1
    assert counts["outbox"] == 1


def test_retry_after_rollback_leaves_no_partial_state(inventory_engine, monkeypatch):
    data = _seed(inventory_engine)

    root = _persist(inventory_engine, _draft(data, status="affected"))

    def _explode(self, connection, **kwargs):
        raise OutboxContentConflictError("forced conflict")

    monkeypatch.setattr(OutboxStore, "append", _explode)
    integration = AssessmentNotificationIntegration()
    with pytest.raises(OutboxContentConflictError):
        with _write(inventory_engine, commit=False) as connection:
            integration.persist(
                connection,
                _draft(
                    data,
                    status="needs_review",
                    supersedes=root.assessment.assessment_id,
                    evaluated_at=_base_time() + timedelta(minutes=5),
                ),
                channel=CHANNEL,
                cve_id=CVE_ID,
                source=SOURCE,
                inventory_snapshot_at=SNAPSHOT_AT,
            )

    monkeypatch.undo()
    # The retried commit succeeds completely.
    retried = _persist(
        inventory_engine,
        _draft(
            data,
            status="needs_review",
            supersedes=root.assessment.assessment_id,
            evaluated_at=_base_time() + timedelta(minutes=5),
        ),
    )
    assert retried.notification_requested is True
    counts = _counts(inventory_engine)
    assert counts["assessment"] == 2
    assert counts["receipt"] == 2
    assert counts["outbox"] == 2


__all__ = []