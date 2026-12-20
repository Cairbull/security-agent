"""Stage 2 shadow validation of Assessment state receipts.

Shadow validation predicts whether the latest Assessment (the chain head) of
one Vulnerability and Inventory snapshot would qualify for skipping because
its recorded dependency state is unchanged. The prediction is diagnostic
only: Stage 2 never skips, prefilters or shortens an Assessment. Every
candidate still executes the complete existing Assessment path.

The validator is read-only, runs on the caller-provided connection inside the
caller-owned transaction, and never raises: every unexpected error fails
closed to ``WOULD_ASSESS_VALIDATION_ERROR``. Missing, malformed, inconsistent,
incomplete or uncertain state never produces ``WOULD_SKIP_UNCHANGED``.

Chain traversal is intentionally duplicated from
``application._resolve_assessment_chain_head`` instead of refactoring it, to
keep the existing Assessment execution path byte-identical in Stage 2. This
duplication is temporary technical debt: it must be reconsidered before
Stage 3 introduces actual skipping. Differential tests pin the equivalence.

Receipt-side checks (schema version, scope, manifest structure, scheme,
digest self-consistency, owners, semantics-digest shape) run before the state
comparison is delegated to ``AssessmentStateReceiptService.validate_receipt``,
so a digest-consistent but structurally wrong receipt is never trusted.
"""

from collections.abc import Iterable
from dataclasses import dataclass, replace
import json
import time

from sqlalchemy import select
from sqlalchemy.engine import Connection

from security_agent.assessment.hashing import CanonicalJSON
from security_agent.assessment.semantics_identity import get_semantics_identity
from security_agent.assessment.state_receipts import (
    ASSESSMENT_STATE_MANIFEST_SCHEME,
    REASON_MANIFEST_DIGEST_MISMATCH,
    REASON_SCOPE_UNAVAILABLE,
    REASON_SEMANTICS_IDENTITY_CHANGED,
    REASON_STATE_MANIFEST_CHANGED,
    AssessmentStateReceiptService,
    OwnerChange,
)
from security_agent.vulnerability.models import (
    ASSESSMENT_STATE_SCHEMA_VERSION,
    Assessment,
    AssessmentStateReceipt,
)


# Shadow decisions. ``WOULD_SKIP_UNCHANGED`` is the only skip-eligible
# prediction; every other decision means the full Assessment must run.
SHADOW_DECISION_SKIP_UNCHANGED = "WOULD_SKIP_UNCHANGED"
SHADOW_DECISION_ASSESS_NO_RECEIPT = "WOULD_ASSESS_NO_RECEIPT"
SHADOW_DECISION_ASSESS_INVALID_RECEIPT = "WOULD_ASSESS_INVALID_RECEIPT"
SHADOW_DECISION_ASSESS_SEMANTICS_CHANGED = "WOULD_ASSESS_SEMANTICS_CHANGED"
SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED = "WOULD_ASSESS_DEPENDENCIES_CHANGED"
SHADOW_DECISION_ASSESS_INCOMPLETE_STATE = "WOULD_ASSESS_INCOMPLETE_STATE"
SHADOW_DECISION_ASSESS_CHAIN_INVALID = "WOULD_ASSESS_CHAIN_INVALID"
SHADOW_DECISION_ASSESS_VALIDATION_ERROR = "WOULD_ASSESS_VALIDATION_ERROR"

SHADOW_ASSESS_DECISIONS = frozenset(
    {
        SHADOW_DECISION_ASSESS_NO_RECEIPT,
        SHADOW_DECISION_ASSESS_INVALID_RECEIPT,
        SHADOW_DECISION_ASSESS_SEMANTICS_CHANGED,
        SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED,
        SHADOW_DECISION_ASSESS_INCOMPLETE_STATE,
        SHADOW_DECISION_ASSESS_CHAIN_INVALID,
        SHADOW_DECISION_ASSESS_VALIDATION_ERROR,
    }
)

# Shadow decision reason codes (lowercase, project convention).
REASON_NO_ASSESSMENT_FOR_SCOPE = "no_assessment_for_scope"
REASON_CHAIN_HEAD_HAS_NO_RECEIPT = "chain_head_has_no_receipt"
REASON_UNSUPPORTED_SCHEMA_VERSION = "unsupported_schema_version"
REASON_SCOPE_MISMATCH = "scope_mismatch"
REASON_MANIFEST_NOT_JSON = "manifest_not_json"
REASON_UNSUPPORTED_MANIFEST_SCHEME = "unsupported_manifest_scheme"
REASON_MANIFEST_OWNERS_MALFORMED = "manifest_owners_malformed"
REASON_SEMANTICS_DIGEST_MALFORMED = "semantics_digest_malformed"
REASON_MULTIPLE_RECEIPTS_FOR_ASSESSMENT = "multiple_receipts_for_assessment"
REASON_SHADOW_VALIDATION_ERROR = "shadow_validation_error"

# Chain resolution statuses (shadow-local vocabulary).
CHAIN_STATUS_EMPTY = "empty"
CHAIN_STATUS_HEAD = "head"
CHAIN_STATUS_INVALID = "invalid"

REASON_CHAIN_ROOT_MISSING_OR_AMBIGUOUS = "chain_root_missing_or_ambiguous"
REASON_CHAIN_BRANCH = "chain_branch"

# Full-Assessment result classes used by the comparison.
ASSESSMENT_RESULT_PERSISTED = "persisted"
ASSESSMENT_RESULT_UNCHANGED = "unchanged"
ASSESSMENT_RESULT_GUARD_SKIPPED = "guard_skipped"
ASSESSMENT_RESULT_ERROR = "error"

# Comparison outcomes between the shadow decision and the full Assessment.
SHADOW_OUTCOME_CORRECT_SKIP = "correct_skip"
SHADOW_OUTCOME_CORRECT_ASSESSMENT = "correct_assessment"
SHADOW_OUTCOME_CONSERVATIVE_MISS = "conservative_miss"
SHADOW_OUTCOME_FALSE_SKIP = "false_skip"
SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT = "false_skip_inconsistent"
SHADOW_OUTCOME_ASSESSMENT_ERROR_AFTER_WOULD_SKIP = (
    "assessment_error_after_would_skip"
)
SHADOW_OUTCOME_GUARD_NOT_COMPARABLE = "guard_not_comparable"
SHADOW_OUTCOME_ASSESSMENT_FAILED = "assessment_failed"

# Critical outcomes: a proven correctness failure of the shadow prediction.
SHADOW_CRITICAL_OUTCOMES = frozenset(
    {
        SHADOW_OUTCOME_FALSE_SKIP,
        SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT,
    }
)

# Review outcome: the full Assessment failed after a skip prediction. The
# failure alone does not prove the shadow validation was incorrect, so this
# is kept distinct from the critical outcomes.
SHADOW_REVIEW_OUTCOME = SHADOW_OUTCOME_ASSESSMENT_ERROR_AFTER_WOULD_SKIP


_SHA256_HEX_CHARACTERS = frozenset("0123456789abcdef")


def _is_sha256_hex(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in _SHA256_HEX_CHARACTERS for character in value)
    )


@dataclass(frozen=True)
class ChainResolution:
    """Outcome of resolving one Assessment chain, without raising.

    ``status`` is ``empty`` (no Assessment rows for the scope), ``head`` (one
    linear chain resolved; ``head_assessment_id`` is the terminal node) or
    ``invalid`` (no root, multiple roots or a branch; ``reason`` explains).
    An invalid or ambiguous chain never carries a head.
    """

    status: str
    head_assessment_id: int | None
    reason: str | None


def resolve_chain_head(rows: Iterable[tuple[int, int | None]]) -> ChainResolution:
    """Pure chain traversal over ``(id, supersedes_assessment_id)`` pairs.

    Mirrors ``application._resolve_assessment_chain_head`` exactly: no rows
    means ``empty``; anything other than exactly one root means ``invalid``;
    a branch means ``invalid``. Never raises and never reports a chain as
    skippable when it is invalid or ambiguous.
    """
    predecessors: dict[int, int | None] = {}
    for assessment_id, supersedes_assessment_id in rows:
        predecessors[int(assessment_id)] = (
            None if supersedes_assessment_id is None else int(supersedes_assessment_id)
        )
    if not predecessors:
        return ChainResolution(
            status=CHAIN_STATUS_EMPTY, head_assessment_id=None, reason=None
        )
    roots = [
        assessment_id
        for assessment_id, supersedes in predecessors.items()
        if supersedes is None
    ]
    if len(roots) != 1:
        return ChainResolution(
            status=CHAIN_STATUS_INVALID,
            head_assessment_id=None,
            reason=REASON_CHAIN_ROOT_MISSING_OR_AMBIGUOUS,
        )
    head = roots[0]
    seen = {head}
    while True:
        successors = [
            candidate
            for candidate, predecessor in predecessors.items()
            if predecessor == head and candidate not in seen
        ]
        if not successors:
            return ChainResolution(
                status=CHAIN_STATUS_HEAD, head_assessment_id=head, reason=None
            )
        if len(successors) > 1:
            return ChainResolution(
                status=CHAIN_STATUS_INVALID,
                head_assessment_id=None,
                reason=REASON_CHAIN_BRANCH,
            )
        head = successors[0]
        seen.add(head)


def _resolve_chain_head_from_database(
    connection: Connection, *, vulnerability_id: int, inventory_snapshot_id: int
) -> ChainResolution:
    """Read one scope's Assessment chain and resolve it without raising."""
    table = Assessment.__table__
    rows = connection.execute(
        select(table.c.id, table.c.supersedes_assessment_id).where(
            table.c.vulnerability_id == vulnerability_id,
            table.c.inventory_snapshot_id == inventory_snapshot_id,
        )
    ).all()
    return resolve_chain_head(
        (
            (int(row[0]), None if row[1] is None else int(row[1]))
            for row in rows
        )
    )


@dataclass(frozen=True)
class ShadowValidationResult:
    """One shadow validation outcome for one Vulnerability and snapshot.

    ``current_manifest_digest`` is filled only when it is cheaply available:
    equal to the receipt digest for ``WOULD_SKIP_UNCHANGED`` (proven equal)
    and rebuilt for ``WOULD_ASSESS_DEPENDENCIES_CHANGED``; ``None`` elsewhere.
    """

    decision: str
    reasons: tuple[str, ...]
    chain_head_assessment_id: int | None
    receipt_id: int | None
    receipt_manifest_digest: str | None
    current_manifest_digest: str | None
    semantics_match: bool | None
    changed_owners: tuple[OwnerChange, ...]
    validation_duration_ms: float


@dataclass(frozen=True)
class ShadowCandidateDiagnostics:
    """Per-candidate shadow diagnostics record (in memory only).

    Holds identifiers and digests only — never manifests or sensitive data.
    """

    vulnerability_id: int
    inventory_snapshot_id: int
    chain_head_assessment_id: int | None
    receipt_id: int | None
    decision: str
    reasons: tuple[str, ...]
    receipt_manifest_digest: str | None
    current_manifest_digest: str | None
    semantics_match: bool | None
    changed_owner_count: int
    validation_duration_ms: float
    comparison: str | None


def build_shadow_candidate_diagnostics(
    validation: ShadowValidationResult,
    *,
    vulnerability_id: int,
    inventory_snapshot_id: int,
    comparison: str | None = None,
) -> ShadowCandidateDiagnostics:
    """Project one validation result plus its comparison into diagnostics."""
    return ShadowCandidateDiagnostics(
        vulnerability_id=vulnerability_id,
        inventory_snapshot_id=inventory_snapshot_id,
        chain_head_assessment_id=validation.chain_head_assessment_id,
        receipt_id=validation.receipt_id,
        decision=validation.decision,
        reasons=validation.reasons,
        receipt_manifest_digest=validation.receipt_manifest_digest,
        current_manifest_digest=validation.current_manifest_digest,
        semantics_match=validation.semantics_match,
        changed_owner_count=len(validation.changed_owners),
        validation_duration_ms=validation.validation_duration_ms,
        comparison=comparison,
    )


def classify_shadow_outcome(decision: str, assessment_outcome: str) -> str:
    """Classify one shadow decision against the full Assessment result.

    Pure function over the closed outcome sets. ``false_skip`` and
    ``false_skip_inconsistent`` are critical correctness failures;
    ``assessment_error_after_would_skip`` is a review finding whose failure
    does not by itself prove the shadow validation was incorrect;
    ``conservative_miss`` is a performance opportunity, not an error.
    """
    if decision == SHADOW_DECISION_SKIP_UNCHANGED:
        if assessment_outcome == ASSESSMENT_RESULT_PERSISTED:
            return SHADOW_OUTCOME_FALSE_SKIP
        if assessment_outcome == ASSESSMENT_RESULT_UNCHANGED:
            return SHADOW_OUTCOME_CORRECT_SKIP
        if assessment_outcome == ASSESSMENT_RESULT_GUARD_SKIPPED:
            return SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT
        if assessment_outcome == ASSESSMENT_RESULT_ERROR:
            return SHADOW_OUTCOME_ASSESSMENT_ERROR_AFTER_WOULD_SKIP
        raise ValueError(
            "Unknown Assessment outcome: {!r}.".format(assessment_outcome)
        )
    if assessment_outcome == ASSESSMENT_RESULT_PERSISTED:
        return SHADOW_OUTCOME_CORRECT_ASSESSMENT
    if assessment_outcome == ASSESSMENT_RESULT_UNCHANGED:
        return SHADOW_OUTCOME_CONSERVATIVE_MISS
    if assessment_outcome == ASSESSMENT_RESULT_GUARD_SKIPPED:
        return SHADOW_OUTCOME_GUARD_NOT_COMPARABLE
    if assessment_outcome == ASSESSMENT_RESULT_ERROR:
        return SHADOW_OUTCOME_ASSESSMENT_FAILED
    raise ValueError(
        "Unknown Assessment outcome: {!r}.".format(assessment_outcome)
    )


class ShadowAssessmentValidator:
    """Predict receipt-based skip eligibility without ever skipping.

    Every method reads through the caller-provided connection and never opens
    or commits a transaction. :meth:`validate` never raises: unexpected
    errors fail closed to ``WOULD_ASSESS_VALIDATION_ERROR``.
    """

    def __init__(
        self, *, receipt_service: AssessmentStateReceiptService | None = None
    ) -> None:
        self._receipt_service = receipt_service or AssessmentStateReceiptService()

    def validate(
        self,
        connection: Connection,
        *,
        vulnerability_id: int,
        inventory_snapshot_id: int,
    ) -> ShadowValidationResult:
        started = time.perf_counter()
        try:
            result = self._validate(
                connection,
                vulnerability_id=vulnerability_id,
                inventory_snapshot_id=inventory_snapshot_id,
            )
        except Exception:
            # Fail closed: a validation error never turns into a skip and
            # never propagates into the Assessment path.
            result = ShadowValidationResult(
                decision=SHADOW_DECISION_ASSESS_VALIDATION_ERROR,
                reasons=(REASON_SHADOW_VALIDATION_ERROR,),
                chain_head_assessment_id=None,
                receipt_id=None,
                receipt_manifest_digest=None,
                current_manifest_digest=None,
                semantics_match=None,
                changed_owners=(),
                validation_duration_ms=0.0,
            )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return replace(result, validation_duration_ms=elapsed_ms)

    def _validate(
        self,
        connection: Connection,
        *,
        vulnerability_id: int,
        inventory_snapshot_id: int,
    ) -> ShadowValidationResult:
        chain = _resolve_chain_head_from_database(
            connection,
            vulnerability_id=vulnerability_id,
            inventory_snapshot_id=inventory_snapshot_id,
        )
        if chain.status == CHAIN_STATUS_EMPTY:
            return self._make_result(
                SHADOW_DECISION_ASSESS_NO_RECEIPT,
                (REASON_NO_ASSESSMENT_FOR_SCOPE,),
                chain,
            )
        if chain.status == CHAIN_STATUS_INVALID:
            return self._make_result(
                SHADOW_DECISION_ASSESS_CHAIN_INVALID,
                (chain.reason,),
                chain,
            )

        head_id = chain.head_assessment_id
        table = AssessmentStateReceipt.__table__
        receipts = connection.execute(
            select(table).where(table.c.assessment_id == head_id)
        ).mappings().all()
        if not receipts:
            return self._make_result(
                SHADOW_DECISION_ASSESS_NO_RECEIPT,
                (REASON_CHAIN_HEAD_HAS_NO_RECEIPT,),
                chain,
            )
        if len(receipts) > 1:
            # Defensive: the unique assessment_id constraint makes this
            # unreachable; an inconsistent lookup must never skip.
            return self._make_result(
                SHADOW_DECISION_ASSESS_INVALID_RECEIPT,
                (REASON_MULTIPLE_RECEIPTS_FOR_ASSESSMENT,),
                chain,
            )
        receipt = receipts[0]

        problems: list[str] = []
        if str(receipt["schema_version"]) != ASSESSMENT_STATE_SCHEMA_VERSION:
            problems.append(REASON_UNSUPPORTED_SCHEMA_VERSION)
        if (
            int(receipt["assessment_id"]) != head_id
            or int(receipt["vulnerability_id"]) != vulnerability_id
            or int(receipt["inventory_snapshot_id"]) != inventory_snapshot_id
        ):
            problems.append(REASON_SCOPE_MISMATCH)
        recorded_digest = str(receipt["manifest_digest"])
        digest_wellformed = _is_sha256_hex(recorded_digest)
        if not digest_wellformed:
            problems.append(REASON_MANIFEST_DIGEST_MISMATCH)
        if not _is_sha256_hex(str(receipt["semantics_digest"])):
            problems.append(REASON_SEMANTICS_DIGEST_MALFORMED)

        recorded_payload = None
        try:
            recorded_payload = json.loads(str(receipt["manifest_json"]))
        except ValueError:
            pass
        if not isinstance(recorded_payload, dict):
            problems.append(REASON_MANIFEST_NOT_JSON)
        else:
            if recorded_payload.get("scheme") != ASSESSMENT_STATE_MANIFEST_SCHEME:
                problems.append(REASON_UNSUPPORTED_MANIFEST_SCHEME)
            if (
                recorded_payload.get("vulnerability_id") != vulnerability_id
                or recorded_payload.get("inventory_snapshot_id")
                != inventory_snapshot_id
            ):
                problems.append(REASON_SCOPE_MISMATCH)
            owners = recorded_payload.get("owners")
            if not isinstance(owners, list):
                problems.append(REASON_MANIFEST_OWNERS_MALFORMED)
            else:
                for item in owners:
                    try:
                        str(item["owner_type"])
                        int(item["owner_id"])
                        int(item["version"])
                    except (KeyError, TypeError, ValueError):
                        problems.append(REASON_MANIFEST_OWNERS_MALFORMED)
                        break
            if digest_wellformed and CanonicalJSON.digest(
                recorded_payload
            ) != recorded_digest:
                problems.append(REASON_MANIFEST_DIGEST_MISMATCH)

        if problems:
            return self._make_result(
                SHADOW_DECISION_ASSESS_INVALID_RECEIPT,
                tuple(dict.fromkeys(problems)),
                chain,
                receipt=receipt,
            )

        current_semantics = get_semantics_identity()
        semantics_match = str(receipt["semantics_digest"]) == current_semantics

        validation = self._receipt_service.validate_receipt(connection, receipt)
        receipt_digest = str(receipt["manifest_digest"])
        if validation.valid:
            return ShadowValidationResult(
                decision=SHADOW_DECISION_SKIP_UNCHANGED,
                reasons=(),
                chain_head_assessment_id=head_id,
                receipt_id=int(receipt["id"]),
                receipt_manifest_digest=receipt_digest,
                # Proven equal: the validator compared canonical manifests.
                current_manifest_digest=receipt_digest,
                semantics_match=semantics_match,
                changed_owners=(),
                validation_duration_ms=0.0,
            )

        reasons = set(validation.reasons)
        # Fixed precedence: receipt corruption first, then state gaps, then
        # build identity, then dependency drift. All are ASSESS decisions.
        if REASON_MANIFEST_DIGEST_MISMATCH in reasons:
            decision = SHADOW_DECISION_ASSESS_INVALID_RECEIPT
            decision_reason = REASON_MANIFEST_DIGEST_MISMATCH
        elif REASON_SCOPE_UNAVAILABLE in reasons:
            decision = SHADOW_DECISION_ASSESS_INCOMPLETE_STATE
            decision_reason = REASON_SCOPE_UNAVAILABLE
        elif REASON_SEMANTICS_IDENTITY_CHANGED in reasons:
            decision = SHADOW_DECISION_ASSESS_SEMANTICS_CHANGED
            decision_reason = REASON_SEMANTICS_IDENTITY_CHANGED
        elif REASON_STATE_MANIFEST_CHANGED in reasons:
            decision = SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED
            decision_reason = REASON_STATE_MANIFEST_CHANGED
        else:
            # An unrecognised reason set is uncertain state: fail closed.
            decision = SHADOW_DECISION_ASSESS_VALIDATION_ERROR
            decision_reason = REASON_SHADOW_VALIDATION_ERROR

        current_digest = None
        if decision == SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED:
            # Best-effort diagnostic: a rebuild failure must never change
            # the already-determined decision.
            try:
                current_digest = self._receipt_service.build_manifest(
                    connection,
                    vulnerability_id=vulnerability_id,
                    inventory_snapshot_id=inventory_snapshot_id,
                ).digest()
            except Exception:
                current_digest = None

        return ShadowValidationResult(
            decision=decision,
            reasons=(decision_reason,),
            chain_head_assessment_id=head_id,
            receipt_id=int(receipt["id"]),
            receipt_manifest_digest=receipt_digest,
            current_manifest_digest=current_digest,
            semantics_match=semantics_match,
            changed_owners=validation.changed_owners,
            validation_duration_ms=0.0,
        )

    @staticmethod
    def _make_result(
        decision: str,
        reasons: tuple[str, ...],
        chain: ChainResolution,
        *,
        receipt=None,
    ) -> ShadowValidationResult:
        return ShadowValidationResult(
            decision=decision,
            reasons=reasons,
            chain_head_assessment_id=chain.head_assessment_id,
            receipt_id=None if receipt is None else int(receipt["id"]),
            receipt_manifest_digest=(
                None if receipt is None else str(receipt["manifest_digest"])
            ),
            current_manifest_digest=None,
            semantics_match=None,
            changed_owners=(),
            validation_duration_ms=0.0,
        )


__all__ = [
    "ASSESSMENT_RESULT_ERROR",
    "ASSESSMENT_RESULT_GUARD_SKIPPED",
    "ASSESSMENT_RESULT_PERSISTED",
    "ASSESSMENT_RESULT_UNCHANGED",
    "ChainResolution",
    "ShadowAssessmentValidator",
    "ShadowCandidateDiagnostics",
    "ShadowValidationResult",
    "SHADOW_ASSESS_DECISIONS",
    "SHADOW_CRITICAL_OUTCOMES",
    "SHADOW_DECISION_ASSESS_CHAIN_INVALID",
    "SHADOW_DECISION_ASSESS_DEPENDENCIES_CHANGED",
    "SHADOW_DECISION_ASSESS_INCOMPLETE_STATE",
    "SHADOW_DECISION_ASSESS_INVALID_RECEIPT",
    "SHADOW_DECISION_ASSESS_NO_RECEIPT",
    "SHADOW_DECISION_ASSESS_SEMANTICS_CHANGED",
    "SHADOW_DECISION_ASSESS_VALIDATION_ERROR",
    "SHADOW_DECISION_SKIP_UNCHANGED",
    "SHADOW_OUTCOME_ASSESSMENT_ERROR_AFTER_WOULD_SKIP",
    "SHADOW_OUTCOME_ASSESSMENT_FAILED",
    "SHADOW_OUTCOME_CONSERVATIVE_MISS",
    "SHADOW_OUTCOME_CORRECT_ASSESSMENT",
    "SHADOW_OUTCOME_CORRECT_SKIP",
    "SHADOW_OUTCOME_FALSE_SKIP",
    "SHADOW_OUTCOME_FALSE_SKIP_INCONSISTENT",
    "SHADOW_OUTCOME_GUARD_NOT_COMPARABLE",
    "SHADOW_REVIEW_OUTCOME",
    "build_shadow_candidate_diagnostics",
    "classify_shadow_outcome",
    "resolve_chain_head",
]