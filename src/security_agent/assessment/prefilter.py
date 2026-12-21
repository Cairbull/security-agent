"""Conservative Assessment prefilter for the post-sync candidate loop.

The prefilter decides, from persisted state alone, whether the chain-head
Assessment of one Vulnerability and Inventory snapshot can be reused without
recomputing anything. Eligibility is a pure function of persisted state:

* chain integrity (one covering linear path, valid head);
* receipt presence and uniqueness for the chain head;
* stored-result and receipt integrity (shared validator, including semantics
  identity, dependency-state equality, sealed snapshot and currency, and the
  distribution guard);

On success the caller may skip the full Assessment. The prefilter itself is
read-only: it never constructs a draft, never recomputes the Assessment or
its input fingerprint, and never writes Assessment, receipt or Outbox data.
Every failure, malformed state and unexpected error fails closed to
ineligible, so the full runner always keeps the final decision.

Operational faults of the shared integrity validator (database errors,
unclearable scope) surface as the ``validation_unavailable`` ineligibility
reason; the caller warning-logs them and lets the full runner determine the
candidate's fate. The prefilter never turns an operational fault into a skip.
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.engine import Connection

from security_agent.assessment.chain import (
    CHAIN_STATUS_EMPTY,
    CHAIN_STATUS_INVALID,
    load_chain_rows,
    resolve_chain,
)
from security_agent.assessment.stored_result_integrity import (
    StoredResultIntegrityError,
    StoredResultIntegrityValidator,
)
from security_agent.vulnerability.models import Assessment


# The skip reason reported when the prefilter authorizes reuse.
PREFILTER_SKIP_REASON = "assessment_state_unchanged"

# Ineligibility reason codes (closed set, diagnostics only).
REASON_NO_ASSESSMENT_FOR_SCOPE = "no_assessment_for_scope"
REASON_CHAIN_INVALID = "chain_invalid"
REASON_ASSESSMENT_MISSING = "assessment_missing"
REASON_INVALID_STORED_RESULT = "invalid_stored_result"
REASON_VALIDATION_UNAVAILABLE = "validation_unavailable"
REASON_PREFILTER_ERROR = "prefilter_error"


@dataclass(frozen=True)
class PrefilterResult:
    """Outcome of one prefilter evaluation.

    ``eligible`` is true only when every persisted-state check passed; the
    stored chain-head fields then carry the result the caller may report for
    the skip. ``reason`` and ``details`` explain ineligibility with closed
    codes and never carry sensitive payload content.
    """

    eligible: bool
    reason: str | None
    details: tuple[str, ...]
    chain_head_assessment_id: int | None
    receipt_id: int | None
    receipt_manifest_digest: str | None
    stored_status: str | None
    stored_reason_code: str | None
    stored_summary: str | None
    guard_applied: bool
    excluded_claims: int


class AssessmentPrefilter:
    """Predict receipt-based skip eligibility from persisted state only.

    :meth:`evaluate` never raises: every unexpected error fails closed to
    ineligible. Every method reads through the caller-provided connection
    inside the caller-owned transaction and never writes.
    """

    def __init__(
        self, *, integrity_validator: StoredResultIntegrityValidator | None = None
    ) -> None:
        self._integrity_validator = (
            integrity_validator or StoredResultIntegrityValidator()
        )

    def evaluate(
        self,
        connection: Connection,
        *,
        vulnerability_id: int,
        inventory_snapshot_id: int,
    ) -> PrefilterResult:
        try:
            return self._evaluate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=inventory_snapshot_id,
            )
        except StoredResultIntegrityError:
            # Operational fault of the shared validator: fail closed and let
            # the caller surface it; never a skip, never a successor here.
            return PrefilterResult(
                eligible=False,
                reason=REASON_VALIDATION_UNAVAILABLE,
                details=(),
                chain_head_assessment_id=None,
                receipt_id=None,
                receipt_manifest_digest=None,
                stored_status=None,
                stored_reason_code=None,
                stored_summary=None,
                guard_applied=False,
                excluded_claims=0,
            )
        except Exception:
            return PrefilterResult(
                eligible=False,
                reason=REASON_PREFILTER_ERROR,
                details=(),
                chain_head_assessment_id=None,
                receipt_id=None,
                receipt_manifest_digest=None,
                stored_status=None,
                stored_reason_code=None,
                stored_summary=None,
                guard_applied=False,
                excluded_claims=0,
            )

    def _evaluate(
        self,
        connection: Connection,
        *,
        vulnerability_id: int,
        inventory_snapshot_id: int,
    ) -> PrefilterResult:
        rows = load_chain_rows(
            connection,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
        )
        resolution = resolve_chain(rows)
        if resolution.status == CHAIN_STATUS_EMPTY:
            return self._ineligible(REASON_NO_ASSESSMENT_FOR_SCOPE)
        if resolution.status == CHAIN_STATUS_INVALID:
            return self._ineligible(
                REASON_CHAIN_INVALID, details=(resolution.reason,)
            )

        head_id = resolution.head_assessment_id
        table = Assessment.__table__
        row = connection.execute(
            select(table).where(table.c.id == head_id)
        ).mappings().one_or_none()
        if row is None or int(row["id"]) != head_id:
            # Defensive: the chain rows are Assessment rows; an unreadable
            # head can never authorize a skip.
            return self._ineligible(REASON_ASSESSMENT_MISSING)

        integrity = self._integrity_validator.validate(
            connection,
            assessment=row,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
            check_snapshot_currency=True,
        )
        if not integrity.valid:
            return self._ineligible(
                REASON_INVALID_STORED_RESULT,
                details=integrity.reasons,
                chain_head_assessment_id=head_id,
                receipt_id=integrity.receipt_id,
                receipt_manifest_digest=integrity.receipt_manifest_digest,
            )

        guard_applied, excluded_claims = _guard_facts(row)
        return PrefilterResult(
            eligible=True,
            reason=None,
            details=(),
            chain_head_assessment_id=head_id,
            receipt_id=integrity.receipt_id,
            receipt_manifest_digest=integrity.receipt_manifest_digest,
            stored_status=str(row["status"]),
            stored_reason_code=str(row["reason_code"]),
            stored_summary=str(row["summary"]),
            guard_applied=guard_applied,
            excluded_claims=excluded_claims,
        )

    @staticmethod
    def _ineligible(reason: str, *, details: tuple[str, ...] = (), **fields) -> PrefilterResult:
        defaults = dict(
            chain_head_assessment_id=None,
            receipt_id=None,
            receipt_manifest_digest=None,
            stored_status=None,
            stored_reason_code=None,
            stored_summary=None,
            guard_applied=False,
            excluded_claims=0,
        )
        defaults.update(fields)
        return PrefilterResult(
            eligible=False, reason=reason, details=details, **defaults
        )


def _guard_facts(row) -> tuple[bool, int]:
    """Read the guard projection of a validated stored trace, defensively."""
    trace = row["decision_trace"]
    if isinstance(trace, dict):
        guard = trace.get("guard")
        if isinstance(guard, dict):
            applied = guard.get("applied")
            excluded = guard.get("excluded_claims")
            if type(applied) is bool and type(excluded) is int and excluded >= 0:
                return applied, excluded
    return False, 0


__all__ = [
    "PREFILTER_SKIP_REASON",
    "REASON_ASSESSMENT_MISSING",
    "REASON_CHAIN_INVALID",
    "REASON_INVALID_STORED_RESULT",
    "REASON_NO_ASSESSMENT_FOR_SCOPE",
    "REASON_PREFILTER_ERROR",
    "REASON_VALIDATION_UNAVAILABLE",
    "AssessmentPrefilter",
    "PrefilterResult",
]