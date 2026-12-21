"""Unit tests for the canonical strict Assessment chain resolver.

The resolver is a pure function: these tests verify it against an independent
reference definition of a single covering linear path (exhaustive small-graph
verification), permutation independence, deterministic rejection, iterative
traversal without recursion-limit dependence, and the closed rejection
vocabulary.
"""

import itertools

import pytest

from security_agent.assessment.chain import (
    CHAIN_REASON_BRANCH,
    CHAIN_REASON_DISCONNECTED_COMPONENT,
    CHAIN_REASON_DUPLICATE_ID,
    CHAIN_REASON_MALFORMED_ID,
    CHAIN_REASON_MISSING_PREDECESSOR,
    CHAIN_REASON_MISSING_ROOT,
    CHAIN_REASON_MULTIPLE_ROOTS,
    CHAIN_REASON_REACHABLE_CYCLE,
    CHAIN_REASON_SELF_LINK,
    CHAIN_REASON_UNREACHABLE_CYCLE,
    CHAIN_STATUS_EMPTY,
    CHAIN_STATUS_INVALID,
    CHAIN_STATUS_VALID,
    ChainResolution,
    resolve_chain,
)

CLOSED_REASONS = frozenset(
    {
        CHAIN_REASON_MALFORMED_ID,
        CHAIN_REASON_DUPLICATE_ID,
        CHAIN_REASON_SELF_LINK,
        CHAIN_REASON_MISSING_PREDECESSOR,
        CHAIN_REASON_MISSING_ROOT,
        CHAIN_REASON_MULTIPLE_ROOTS,
        CHAIN_REASON_BRANCH,
        CHAIN_REASON_REACHABLE_CYCLE,
        CHAIN_REASON_UNREACHABLE_CYCLE,
        CHAIN_REASON_DISCONNECTED_COMPONENT,
    }
)


def _reference_head(rows):
    """Independent reference: the head of the single covering path, or None.

    Written as a set-based walk over well-formed functional graphs; returns
    None for anything that is not exactly one covering linear path.
    """
    try:
        identifiers = [int(assessment_id) for assessment_id, _ in rows]
        predecessors = {
            int(assessment_id): (None if supersedes is None else int(supersedes))
            for assessment_id, supersedes in rows
        }
    except (TypeError, ValueError):
        return None
    if len(set(identifiers)) != len(identifiers):
        return None
    if any(identifier <= 0 for identifier in identifiers):
        return None
    for predecessor in predecessors.values():
        if predecessor is not None and (
            predecessor <= 0 or predecessor not in predecessors
        ):
            return None

    roots = [node for node, predecessor in predecessors.items() if predecessor is None]
    if len(roots) != 1:
        return None

    current = roots[0]
    seen = {current}
    while True:
        successors = [
            node for node, predecessor in predecessors.items() if predecessor == current
        ]
        if not successors:
            break
        if len(successors) > 1:
            return None
        following = successors[0]
        if following in seen:
            return None
        seen.add(following)
        current = following
    if len(seen) != len(identifiers):
        return None
    return current


def _all_graphs(node_count):
    """Every functional graph on ids 1..node_count (each node: None or one predecessor)."""
    identifiers = range(1, node_count + 1)
    for predecessors in itertools.product([None, *identifiers], repeat=node_count):
        yield tuple(
            (identifier, predecessor)
            for identifier, predecessor in zip(identifiers, predecessors)
        )


@pytest.mark.parametrize("node_count", [1, 2, 3, 4, 5])
def test_exhaustive_small_graphs_match_the_reference_definition(node_count):
    for rows in _all_graphs(node_count):
        resolution = resolve_chain(rows)
        expected_head = _reference_head(rows)
        if expected_head is None:
            assert resolution.status == CHAIN_STATUS_INVALID or (
                resolution.status == CHAIN_STATUS_EMPTY and not rows
            )
            if rows:
                assert resolution.head_assessment_id is None
                assert resolution.reason in CLOSED_REASONS
        else:
            assert resolution.status == CHAIN_STATUS_VALID
            assert resolution.head_assessment_id == expected_head
            assert resolution.reason is None


def test_empty_rows_resolve_to_empty_status():
    resolution = resolve_chain(())
    assert resolution.status == CHAIN_STATUS_EMPTY
    assert resolution.head_assessment_id is None
    assert resolution.reason is None


def test_single_node_chain_is_valid():
    resolution = resolve_chain([(7, None)])
    assert resolution.status == CHAIN_STATUS_VALID
    assert resolution.head_assessment_id == 7


def test_linear_chain_resolves_to_the_terminal_head():
    resolution = resolve_chain([(1, None), (2, 1), (3, 2), (4, 3)])
    assert resolution.status == CHAIN_STATUS_VALID
    assert resolution.head_assessment_id == 4


def test_rootless_cycle_is_missing_root():
    resolution = resolve_chain([(1, 2), (2, 1)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.head_assessment_id is None
    assert resolution.reason == CHAIN_REASON_MISSING_ROOT


def test_multiple_roots_are_rejected():
    resolution = resolve_chain([(1, None), (2, None)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.reason == CHAIN_REASON_MULTIPLE_ROOTS


def test_branching_is_rejected():
    resolution = resolve_chain([(1, None), (2, 1), (3, 1)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.reason == CHAIN_REASON_BRANCH


def test_self_link_is_rejected():
    resolution = resolve_chain([(1, 1)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.reason == CHAIN_REASON_SELF_LINK


def test_duplicate_ids_are_rejected():
    resolution = resolve_chain([(1, None), (1, 2)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.reason == CHAIN_REASON_DUPLICATE_ID


def test_missing_predecessor_is_rejected():
    resolution = resolve_chain([(1, None), (2, 9)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.reason == CHAIN_REASON_MISSING_PREDECESSOR


@pytest.mark.parametrize(
    "rows",
    [
        [("5", None)],
        [(1, "1")],
        [(True, None)],
        [(1, False)],
        [(0, None)],
        [(1, 0)],
        [(-1, None)],
        [(1, None), (2, -3)],
    ],
)
def test_malformed_ids_are_rejected(rows):
    resolution = resolve_chain(rows)
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.head_assessment_id is None
    assert resolution.reason == CHAIN_REASON_MALFORMED_ID


def test_residual_cycle_is_unreachable_cycle():
    # One valid path (1 -> 2) plus a disconnected cycle (3 <-> 4).
    resolution = resolve_chain([(1, None), (2, 1), (3, 4), (4, 3)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.head_assessment_id is None
    assert resolution.reason == CHAIN_REASON_UNREACHABLE_CYCLE


def test_cycle_attached_off_the_path_is_unreachable_cycle():
    # Path 1 -> 2; node 3 hangs off the cycle 4 <-> 5 via its predecessor.
    resolution = resolve_chain([(1, None), (2, 1), (3, 4), (4, 5), (5, 4)])
    assert resolution.status == CHAIN_STATUS_INVALID
    assert resolution.reason == CHAIN_REASON_UNREACHABLE_CYCLE


def test_resolution_is_permutation_independent():
    rows = [(1, None), (2, 1), (3, 2), (4, 3)]
    baseline = resolve_chain(rows)
    for shuffled in itertools.permutations(rows):
        assert resolve_chain(shuffled) == baseline
    invalid = [(1, None), (2, 1), (3, 1), (4, 2)]
    reasons = set()
    for shuffled in itertools.permutations(invalid):
        resolution = resolve_chain(shuffled)
        assert resolution.status == CHAIN_STATUS_INVALID
        reasons.add(resolution.reason)
    assert len(reasons) == 1


def test_deep_linear_chain_never_depends_on_recursion():
    depth = 10000
    rows = [(1, None)] + [(node, node - 1) for node in range(2, depth + 1)]
    resolution = resolve_chain(rows)
    assert resolution.status == CHAIN_STATUS_VALID
    assert resolution.head_assessment_id == depth


def test_result_is_a_frozen_chain_resolution():
    resolution = resolve_chain([(1, None)])
    assert isinstance(resolution, ChainResolution)
    with pytest.raises(AttributeError):
        resolution.status = "other"  # type: ignore[misc]


__all__ = []