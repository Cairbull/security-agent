"""Deterministic notification identity for Outbox event keys (v2).

Two Assessment results are notification-equivalent only when every
notification-equivalence field matches: event type, vulnerability ID,
inventory snapshot ID, status, reason code, summary, input fingerprint, CVE ID
(including absence), source (including absence) and inventory snapshot
timestamp (including absence). Deliberately excluded: ``evaluated_at``,
Assessment ID and chain position, receipt ID/manifest/semantics digest,
policy/engine version (not rendered in the notification payload) and all
delivery state (status, attempts, errors, external ID).

The v2 event key is
``assessment-notification:v2:<vulnerability_id>:<inventory_snapshot_id>:<content_digest>``
where the digest is SHA-256 over canonical JSON containing a domain/scheme
identifier and every notification-equivalence field. Serialization is
deterministic (stable key ordering, explicit ``null`` for absent optional
fields), so equivalent payloads share one digest and any change to an
equivalence field changes it.

v1 keys remain readable and deliverable; only new writes use v2 and existing
v1 records are never rewritten.
"""

from security_agent.assessment.hashing import CanonicalJSON
from security_agent.events.exceptions import NotificationIdentityError


NOTIFICATION_IDENTITY_SCHEME = "sa-notification-identity-v2"
EVENT_KEY_PREFIX = "assessment-notification"
EVENT_KEY_VERSION_V2 = "v2"

_SHA256_HEX_CHARACTERS = frozenset("0123456789abcdef")

_IDENTITY_REQUIRED_FIELDS = (
    "event_type",
    "vulnerability_id",
    "inventory_snapshot_id",
    "status",
    "reason_code",
    "summary",
    "input_fingerprint",
)
_IDENTITY_OPTIONAL_FIELDS = ("cve_id", "source", "inventory_snapshot_at")


def notification_identity_fields(
    *,
    event_type: object,
    vulnerability_id: object,
    inventory_snapshot_id: object,
    status: object,
    reason_code: object,
    summary: object,
    input_fingerprint: object,
    cve_id: object = None,
    source: object = None,
    inventory_snapshot_at: object = None,
) -> dict[str, object]:
    """Return the validated canonical identity payload for one notification.

    Fail-closed: every field must carry its declared type; absent optional
    fields are explicit ``None`` so equivalent payloads serialize identically.
    """
    _require_text(event_type, "event_type")
    _require_id(vulnerability_id, "vulnerability_id")
    _require_id(inventory_snapshot_id, "inventory_snapshot_id")
    _require_text(status, "status")
    _require_text(reason_code, "reason_code")
    _require_text(summary, "summary")
    _require_fingerprint(input_fingerprint, "input_fingerprint")
    for name in _IDENTITY_OPTIONAL_FIELDS:
        value = {"cve_id": cve_id, "source": source, "inventory_snapshot_at": inventory_snapshot_at}[name]
        if value is not None:
            _require_text(value, name)
    return {
        "scheme": NOTIFICATION_IDENTITY_SCHEME,
        "event_type": event_type,
        "vulnerability_id": vulnerability_id,
        "inventory_snapshot_id": inventory_snapshot_id,
        "status": status,
        "reason_code": reason_code,
        "summary": summary,
        "input_fingerprint": input_fingerprint,
        "cve_id": cve_id,
        "source": source,
        "inventory_snapshot_at": inventory_snapshot_at,
    }


def notification_content_digest(**fields: object) -> str:
    """Digest the notification-equivalence fields of one candidate notification."""
    try:
        payload = notification_identity_fields(**fields)
    except TypeError as error:
        raise NotificationIdentityError(str(error)) from error
    return CanonicalJSON.digest(payload)


def notification_content_digest_from_payload(payload: object) -> str:
    """Digest the identity fields carried by a stored notification payload.

    Works for v1 and v2 payloads (both carry every equivalence field). Any
    missing key or invalid value raises :class:`NotificationIdentityError`:
    a payload whose identity cannot be established never proves equivalence.
    """
    if not isinstance(payload, dict):
        raise NotificationIdentityError("Notification payload must be a JSON object.")
    values: dict[str, object] = {}
    for name in _IDENTITY_REQUIRED_FIELDS:
        if name not in payload:
            raise NotificationIdentityError(
                "Notification payload is missing identity field {}.".format(name)
            )
        values[name] = payload[name]
    for name in _IDENTITY_OPTIONAL_FIELDS:
        values[name] = payload.get(name)
    return notification_content_digest(**values)


def build_event_key_v2(
    *, vulnerability_id: object, inventory_snapshot_id: object, content_digest: object
) -> str:
    """Build the stable v2 key for one notification identity."""
    _require_id(vulnerability_id, "vulnerability_id")
    _require_id(inventory_snapshot_id, "inventory_snapshot_id")
    _require_fingerprint(content_digest, "content_digest")
    return "{}:{}:{}:{}:{}".format(
        EVENT_KEY_PREFIX,
        EVENT_KEY_VERSION_V2,
        vulnerability_id,
        inventory_snapshot_id,
        content_digest,
    )


def _require_id(value: object, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise NotificationIdentityError("{} must be a positive integer.".format(name))


def _require_text(value: object, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise NotificationIdentityError("{} must be non-empty text.".format(name))


def _require_fingerprint(value: object, name: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _SHA256_HEX_CHARACTERS for character in value)
    ):
        raise NotificationIdentityError(
            "{} must be lowercase SHA-256 hex.".format(name)
        )


__all__ = [
    "EVENT_KEY_PREFIX",
    "EVENT_KEY_VERSION_V2",
    "NOTIFICATION_IDENTITY_SCHEME",
    "build_event_key_v2",
    "notification_content_digest",
    "notification_content_digest_from_payload",
    "notification_identity_fields",
]