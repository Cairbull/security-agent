"""Pure generation of notification events from Assessment results.

An event exists only for Assessments that need the owner's attention. The
generator does not evaluate applicability, read the database or record delivery
state; it accepts the Assessment contract and its already persisted fingerprint.

New writes use the v2 event identity (see :mod:`security_agent.events.notification_identity`):
the key embeds a content digest over every notification-equivalence field, so
changed reason/summary/context produce a distinct key while an equivalent
refresh collides with the previous event and is suppressed upstream. The v1
key builder remains available for reading pre-upgrade rows; existing v1 rows
are never rewritten.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from security_agent.assessment.dto import AssessmentData
from security_agent.assessment.status import AssessmentStatus
from security_agent.events.exceptions import (
    NotificationEventInputError,
    NotificationIdentityError,
)
from security_agent.events.notification_identity import (
    build_event_key_v2,
    notification_content_digest,
)


EVENT_TYPE = "INFRASTRUCTURE_AFFECTED"
EVENT_KEY_VERSION = "v1"
EVENT_KEY_PREFIX = "assessment-notification"
NOTIFIABLE_STATUSES = frozenset(
    {AssessmentStatus.AFFECTED, AssessmentStatus.NEEDS_REVIEW}
)

_UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


@dataclass(frozen=True)
class NotificationEvent:
    """One immutable notification for one Assessment."""

    event_key: str
    event_type: str
    vulnerability_id: int
    inventory_snapshot_id: int
    status: AssessmentStatus
    reason_code: str
    summary: str
    input_fingerprint: str
    evaluated_at: datetime
    cve_id: str | None = None
    source: str | None = None
    inventory_snapshot_at: str | None = None

    def __post_init__(self) -> None:
        _require_text(self.event_key, "event_key")
        _require_text(self.event_type, "event_type")
        _require_id(self.vulnerability_id, "vulnerability_id")
        _require_id(self.inventory_snapshot_id, "inventory_snapshot_id")
        if not isinstance(self.status, AssessmentStatus):
            raise NotificationEventInputError("status must be an AssessmentStatus.")
        if self.status not in NOTIFIABLE_STATUSES:
            raise NotificationEventInputError(
                "status must be affected or needs_review."
            )
        _require_text(self.reason_code, "reason_code")
        _require_text(self.summary, "summary")
        _require_fingerprint(self.input_fingerprint)
        _require_aware_datetime(self.evaluated_at, "evaluated_at")
        object.__setattr__(
            self,
            "evaluated_at",
            self.evaluated_at.astimezone(timezone.utc),
        )
        _require_optional_text(self.cve_id, "cve_id")
        _require_optional_text(self.source, "source")
        _require_optional_timestamp(self.inventory_snapshot_at, "inventory_snapshot_at")


def build_event_key(
    *,
    vulnerability_id: int,
    inventory_snapshot_id: int,
    status: AssessmentStatus,
    input_fingerprint: str,
) -> str:
    """Build the legacy v1 key; kept for reading pre-upgrade rows only.

    New writes use :func:`security_agent.events.notification_identity.build_event_key_v2`,
    whose key embeds a content digest over every notification-equivalence
    field instead of only status and fingerprint.
    """
    _require_id(vulnerability_id, "vulnerability_id")
    _require_id(inventory_snapshot_id, "inventory_snapshot_id")
    if not isinstance(status, AssessmentStatus):
        raise NotificationEventInputError("status must be an AssessmentStatus.")
    _require_fingerprint(input_fingerprint)
    return "{}:{}:{}:{}:{}:{}".format(
        EVENT_KEY_PREFIX,
        EVENT_KEY_VERSION,
        vulnerability_id,
        inventory_snapshot_id,
        status.value,
        input_fingerprint,
    )


def _build_v2_event_key(
    *,
    event_type: str,
    vulnerability_id: int,
    inventory_snapshot_id: int,
    status: AssessmentStatus,
    reason_code: str,
    summary: str,
    input_fingerprint: str,
    cve_id: str | None,
    source: str | None,
    inventory_snapshot_at: str | None,
) -> str:
    """Digest the notification-equivalence fields and build the v2 key."""
    content_digest = notification_content_digest(
        event_type=event_type,
        vulnerability_id=vulnerability_id,
        inventory_snapshot_id=inventory_snapshot_id,
        status=status.value,
        reason_code=reason_code,
        summary=summary,
        input_fingerprint=input_fingerprint,
        cve_id=cve_id,
        source=source,
        inventory_snapshot_at=inventory_snapshot_at,
    )
    return build_event_key_v2(
        vulnerability_id=vulnerability_id,
        inventory_snapshot_id=inventory_snapshot_id,
        content_digest=content_digest,
    )


def generate_notification_event(
    assessment: AssessmentData,
    *,
    input_fingerprint: str,
    cve_id: str | None = None,
    source: str | None = None,
    inventory_snapshot_at: str | None = None,
) -> NotificationEvent | None:
    """Return one event for a notifiable Assessment, otherwise ``None``.

    ``input_fingerprint`` is the persisted Assessment input fingerprint. CVE ID,
    source and Inventory Snapshot time are optional because the Assessment
    contract does not carry them; formatting renders missing values explicitly.
    """
    if not isinstance(assessment, AssessmentData):
        raise NotificationEventInputError("assessment must be an AssessmentData.")
    try:
        status = AssessmentStatus(assessment.status)
    except ValueError as error:
        raise NotificationEventInputError(
            "assessment status is not supported."
        ) from error
    if status not in NOTIFIABLE_STATUSES:
        return None

    try:
        event_key = _build_v2_event_key(
            event_type=EVENT_TYPE,
            vulnerability_id=assessment.vulnerability_id,
            inventory_snapshot_id=assessment.inventory_snapshot_id,
            status=status,
            reason_code=assessment.reason_code,
            summary=assessment.summary,
            input_fingerprint=input_fingerprint,
            cve_id=cve_id,
            source=source,
            inventory_snapshot_at=inventory_snapshot_at,
        )
    except NotificationIdentityError as error:
        # The event-generation API keeps its documented input-error contract;
        # identity digests validate the very same event inputs.
        raise NotificationEventInputError(str(error)) from error

    return NotificationEvent(
        event_key=event_key,
        event_type=EVENT_TYPE,
        vulnerability_id=assessment.vulnerability_id,
        inventory_snapshot_id=assessment.inventory_snapshot_id,
        status=status,
        reason_code=assessment.reason_code,
        summary=assessment.summary,
        input_fingerprint=input_fingerprint,
        evaluated_at=assessment.evaluated_at,
        cve_id=cve_id,
        source=source,
        inventory_snapshot_at=inventory_snapshot_at,
    )


def _require_id(value: object, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise NotificationEventInputError(
            "{} must be a positive integer.".format(name)
        )


def _require_text(value: object, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise NotificationEventInputError(
            "{} must be non-empty text.".format(name)
        )


def _require_optional_text(value: object, name: str) -> None:
    if value is None:
        return
    _require_text(value, name)


def _require_fingerprint(value: object) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise NotificationEventInputError(
            "input_fingerprint must be lowercase SHA-256 hex."
        )


def _require_aware_datetime(value: object, name: str) -> None:
    if not isinstance(value, datetime):
        raise NotificationEventInputError("{} must be a datetime.".format(name))
    if value.tzinfo is None or value.utcoffset() is None:
        raise NotificationEventInputError(
            "{} must be timezone-aware.".format(name)
        )


def _require_optional_timestamp(value: object, name: str) -> None:
    if value is None:
        return
    if not isinstance(value, str):
        raise NotificationEventInputError(
            "{} must be a canonical UTC timestamp.".format(name)
        )
    try:
        datetime.strptime(value, _UTC_FORMAT)
    except ValueError as error:
        raise NotificationEventInputError(
            "{} must use the canonical UTC timestamp format.".format(name)
        ) from error


__all__ = [
    "EVENT_TYPE",
    "EVENT_KEY_VERSION",
    "NOTIFIABLE_STATUSES",
    "NotificationEvent",
    "build_event_key",
    "generate_notification_event",
]
