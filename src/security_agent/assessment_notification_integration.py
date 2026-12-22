"""Application-level integration from Assessment persistence to Outbox append.

Every persisted Assessment (root or successor) is written together with its
state receipt inside the caller's transaction. Notification events use the v2
identity (see :mod:`security_agent.events.notification_identity`).

Equivalent-refresh suppression: when a successor's notification content is
notification-equivalent to its predecessor's (same event type, status, reason
code, summary, fingerprint and context fields), no Outbox row is appended.
The Outbox reflects events as they existed at their creation time: a pending
or delivered event is never cancelled or retracted, and a historically missing
notification is never recreated or repaired here. Changed content always
produces its own v2 event; previous pending events are never suppressed.
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.engine import Connection

from security_agent.assessment.dto import AssessmentDraft
from security_agent.assessment.fingerprint import PreparedInputFingerprint
from security_agent.assessment.persistence import (
    AssessmentPersistenceService,
    PersistedAssessment,
)
from security_agent.events.exceptions import NotificationIdentityError
from security_agent.events.notification import (
    EVENT_TYPE,
    NotificationEvent,
    generate_notification_event,
)
from security_agent.events.notification_identity import (
    notification_content_digest,
)
from security_agent.notifications.payload import notification_event_to_payload
from security_agent.outbox.store import OutboxMessageRecord, OutboxStore
from security_agent.vulnerability.models import Assessment


@dataclass(frozen=True)
class AssessmentNotificationResult:
    """Outcome of one Assessment persistence and notification request."""

    assessment: PersistedAssessment
    event: NotificationEvent | None
    outbox_message: OutboxMessageRecord | None
    notification_requested: bool
    notification_suppressed: bool = False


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
        prepared_fingerprint: PreparedInputFingerprint | None = None,
    ) -> AssessmentNotificationResult:
        persisted = self._assessment_persistence.persist(
            connection,
            draft,
            prepared_fingerprint=prepared_fingerprint,
        )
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

        if (
            draft.assessment.supersedes_assessment_id is not None
            and self._predecessor_identity_matches(
                connection,
                predecessor_assessment_id=draft.assessment.supersedes_assessment_id,
                event=event,
                cve_id=cve_id,
                source=source,
                inventory_snapshot_at=inventory_snapshot_at,
            )
        ):
            # Equivalent refresh: the notification content did not change, so
            # no Outbox row is appended, a delivered notification is not
            # recreated when its row is absent, and missing history is not
            # repaired.
            return AssessmentNotificationResult(
                assessment=persisted,
                event=None,
                outbox_message=None,
                notification_requested=False,
                notification_suppressed=True,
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

    def _predecessor_identity_matches(
        self,
        connection: Connection,
        *,
        predecessor_assessment_id: int,
        event: NotificationEvent,
        cve_id: str | None,
        source: str | None,
        inventory_snapshot_at: str | None,
    ) -> bool:
        """True only when the predecessor carried the same notification identity.

        The comparison reads the predecessor's durable persisted fields; an
        unreadable or invalid predecessor never proves equivalence, so the
        append proceeds (the Outbox conflict verification remains the last
        line of defense).
        """
        table = Assessment.__table__
        row = connection.execute(
            select(
                table.c.vulnerability_id,
                table.c.inventory_snapshot_id,
                table.c.status,
                table.c.reason_code,
                table.c.summary,
                table.c.input_fingerprint,
            ).where(table.c.id == predecessor_assessment_id)
        ).one_or_none()
        if row is None:
            return False
        try:
            predecessor_digest = notification_content_digest(
                event_type=EVENT_TYPE,
                vulnerability_id=int(row[0]),
                inventory_snapshot_id=int(row[1]),
                status=str(row[2]),
                reason_code=str(row[3]),
                summary=str(row[4]),
                input_fingerprint=str(row[5]),
                cve_id=cve_id,
                source=source,
                inventory_snapshot_at=inventory_snapshot_at,
            )
            successor_digest = notification_content_digest(
                event_type=event.event_type,
                vulnerability_id=event.vulnerability_id,
                inventory_snapshot_id=event.inventory_snapshot_id,
                status=event.status.value,
                reason_code=event.reason_code,
                summary=event.summary,
                input_fingerprint=event.input_fingerprint,
                cve_id=event.cve_id,
                source=event.source,
                inventory_snapshot_at=event.inventory_snapshot_at,
            )
        except NotificationIdentityError:
            return False
        return predecessor_digest == successor_digest


__all__ = [
    "AssessmentNotificationIntegration",
    "AssessmentNotificationResult",
]