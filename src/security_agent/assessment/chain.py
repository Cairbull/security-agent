"""Canonical strict resolver for Assessment supersession chains.

One pure, read-only resolver serves the full Assessment runner, the
conservative prefilter and the Stage 2 shadow validation; there is no second
independent traversal. A valid graph forms exactly one covering linear path:
exactly one root, every Assessment on the single path from that root, and no
node visited twice.

The resolver is deterministic and permutation-independent: the same set of
``(id, supersedes_assessment_id)`` rows in any order yields the same status,
head and rejection reason. Traversal is iterative (no recursion), so deep
chains never depend on the recursion limit.

Malformed, duplicate, self-linked, rootless, branching, cyclic (reachable or
unreachable) and disconnected graph shapes are rejected with closed reason
codes. Production constraints normally forbid these shapes; the resolver stays
strict regardless, and consumers map a rejection as they see fit (the runner
raises, the prefilter and the shadow stay ineligible).
"""

from collections.abc import Iterable
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.engine import Connection

from security_agent.vulnerability.models import Assessment


CHAIN_STATUS_EMPTY = "empty"
CHAIN_STATUS_VALID = "valid"
CHAIN_STATUS_INVALID = "invalid"

# Closed rejection reason codes.
CHAIN_REASON_MALFORMED_ID = "chain_malformed_id"
CHAIN_REASON_DUPLICATE_ID = "chain_duplicate_id"
CHAIN_REASON_SELF_LINK = "chain_self_link"
CHAIN_REASON_MISSING_PREDECESSOR = "chain_missing_predecessor"
CHAIN_REASON_MISSING_ROOT = "chain_missing_root"
CHAIN_REASON_MULTIPLE_ROOTS = "chain_multiple_roots"
CHAIN_REASON_BRANCH = "chain_branch"
CHAIN_REASON_REACHABLE_CYCLE = "chain_reachable_cycle"
CHAIN_REASON_UNREACHABLE_CYCLE = "chain_unreachable_cycle"
CHAIN_REASON_DISCONNECTED_COMPONENT = "chain_disconnected_component"


@dataclass(frozen=True)
class ChainResolution:
    """Outcome of resolving one Assessment chain.

    ``status`` is ``empty`` (no rows), ``valid`` (one covering linear path;
    ``head_assessment_id`` is the terminal node) or ``invalid`` (``reason``
    explains; an invalid chain never carries a head).
    """

    status: str
    head_assessment_id: int | None
    reason: str | None


def load_chain_rows(
    connection: Connection, *, vulnerability_id: int, inventory_snapshot_id: int
) -> tuple[tuple[object, object], ...]:
    """Read one scope's ``(id, supersedes_assessment_id)`` pairs without resolving."""
    table = Assessment.__table__
    rows = connection.execute(
        select(table.c.id, table.c.supersedes_assessment_id).where(
            table.c.vulnerability_id == vulnerability_id,
            table.c.inventory_snapshot_id == inventory_snapshot_id,
        )
    ).all()
    return tuple((row[0], row[1]) for row in rows)


def resolve_chain(rows: Iterable[tuple[object, object]]) -> ChainResolution:
    """Resolve one chain strictly; never raises and never fabricates a head.

    ``rows`` are ``(id, supersedes_assessment_id)`` pairs; ``supersedes`` of
    ``None`` marks a root. The resolver validates every id, then requires the
    graph to be exactly one covering linear path.
    """
    predecessors: dict[int, int | None] = {}
    for row in rows:
        assessment_id, supersedes = row
        if not _is_positive_int(assessment_id):
            return _invalid(CHAIN_REASON_MALFORMED_ID)
        node = int(assessment_id)
        if node in predecessors:
            return _invalid(CHAIN_REASON_DUPLICATE_ID)
        if supersedes is None:
            predecessor: int | None = None
        else:
            if not _is_positive_int(supersedes):
                return _invalid(CHAIN_REASON_MALFORMED_ID)
            predecessor = int(supersedes)
            if predecessor == node:
                return _invalid(CHAIN_REASON_SELF_LINK)
        predecessors[node] = predecessor

    if not predecessors:
        return ChainResolution(CHAIN_STATUS_EMPTY, None, None)

    identifiers = frozenset(predecessors)
    for predecessor in predecessors.values():
        if predecessor is not None and predecessor not in identifiers:
            return _invalid(CHAIN_REASON_MISSING_PREDECESSOR)

    roots = sorted(node for node, predecessor in predecessors.items() if predecessor is None)
    if not roots:
        # Every node has a predecessor, so any backward walk must cycle.
        return _invalid(CHAIN_REASON_MISSING_ROOT)
    if len(roots) > 1:
        return _invalid(CHAIN_REASON_MULTIPLE_ROOTS)

    successors: dict[int, list[int]] = {}
    for node, predecessor in predecessors.items():
        if predecessor is not None:
            successors.setdefault(predecessor, []).append(node)

    head = roots[0]
    seen = {head}
    while True:
        candidates = successors.get(head, ())
        if not candidates:
            break
        if len(candidates) > 1:
            return _invalid(CHAIN_REASON_BRANCH)
        following = candidates[0]
        if following in seen:
            return _invalid(CHAIN_REASON_REACHABLE_CYCLE)
        seen.add(following)
        head = following

    residual = set(identifiers) - seen
    if residual:
        # Under the checks above every residual predecessor stays inside the
        # residual set, so a residual trace must cycle; the defensive branches
        # keep the closed vocabulary honest if that invariant ever changes.
        for node in sorted(residual):
            traced: set[int] = set()
            current = node
            while current not in traced:
                traced.add(current)
                predecessor = predecessors[current]
                if predecessor is None or predecessor in seen:
                    return _invalid(CHAIN_REASON_DISCONNECTED_COMPONENT)
                current = predecessor
            return _invalid(CHAIN_REASON_UNREACHABLE_CYCLE)

    return ChainResolution(CHAIN_STATUS_VALID, head, None)


def _is_positive_int(value: object) -> bool:
    return type(value) is int and value > 0


def _invalid(reason: str) -> ChainResolution:
    return ChainResolution(CHAIN_STATUS_INVALID, None, reason)


__all__ = [
    "CHAIN_REASON_BRANCH",
    "CHAIN_REASON_DISCONNECTED_COMPONENT",
    "CHAIN_REASON_DUPLICATE_ID",
    "CHAIN_REASON_MALFORMED_ID",
    "CHAIN_REASON_MISSING_PREDECESSOR",
    "CHAIN_REASON_MISSING_ROOT",
    "CHAIN_REASON_MULTIPLE_ROOTS",
    "CHAIN_REASON_REACHABLE_CYCLE",
    "CHAIN_REASON_SELF_LINK",
    "CHAIN_REASON_UNREACHABLE_CYCLE",
    "CHAIN_STATUS_EMPTY",
    "CHAIN_STATUS_INVALID",
    "CHAIN_STATUS_VALID",
    "ChainResolution",
    "load_chain_rows",
    "resolve_chain",
]