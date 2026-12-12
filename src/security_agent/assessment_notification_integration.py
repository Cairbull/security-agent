"""Application-level integration from Assessment persistence to Outbox append."""

from dataclasses import dataclass

from sqlalchemy.engine import Connection

from security_agent.assessment.dto import AssessmentDraft
from security_agent.assessment.persistence import (
    AssessmentPersistenceService,
    PersistedAssessment,
)
from security_agent.events.notification import (
    NotificationEvent,
    generate_notification_event,
)
from security_agent.notifications.payload import notification_event_to_payload
from security_agent.outbox.store import OutboxMessageRecord, OutboxStore


@dataclass(frozen=True)
class AssessmentNotificationResult:
    """Outcome of one Assessment persistence and notification request."""

    assessment: PersistedAssessment
    event: NotificationEvent | None
    outbox_message: OutboxMessageRecord | None
    notification_requested: bool


class AssessmentNotificationIntegration:
    """Persist an Assessment and enqueue its notification in one caller transaction.

    The service never opens, commits or rolls back a transaction. Failures are
    propagated so the caller can roll back the complete outer transaction.
    """

    def __init__(
        self,
        *,
        assessment_persistence: AssessmentPersistenceService | None = None,
        outbox_store: OutboxStore | None = None,
    ) -> None:
        self._assessment_persistence = assessment_persistence or AssessmentPersistenceService()
        self._outbox_store = outbox_store or OutboxStore()

    def persist(
        self,
        connection: Connection,
        draft: AssessmentDraft,
        *,
        channel: str,
        cve_id: str | None = None,
        source: str | None = None,
        inventory_snapshot_at: str | None = None,
    ) -> AssessmentNotificationResult:
        persisted = self._assessment_persistence.persist(connection, draft)
        event = generate_notification_event(
            draft.assessment,
            input_fingerprint=persisted.input_fingerprint,
            cve_id=cve_id,
            source=source,
            inventory_snapshot_at=inventory_snapshot_at,
        )
        if event is None:
            return AssessmentNotificationResult(
                assessment=persisted,
                event=None,
                outbox_message=None,
                notification_requested=False,
            )

        payload = notification_event_to_payload(event)
        message = self._outbox_store.append(
            connection,
            event_key=event.event_key,
            event_type=event.event_type,
            channel=channel,
            payload_json=payload,
        )
        return AssessmentNotificationResult(
            assessment=persisted,
            event=event,
            outbox_message=message,
            notification_requested=True,
        )


__all__ = [
    "AssessmentNotificationIntegration",
    "AssessmentNotificationResult",
]
