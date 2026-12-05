"""Explicit compatibility checks between interpreted Claim version scopes."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from security_agent.assessment.claim_version_scope import ClaimVersionScope, ScopeKind, VersionDomain
from security_agent.assessment.version_comparison import (
    VersionComparisonOutcome,
    VersionComparisonResult,
    VersionValue,
)


class VersionScopeCompatibility(StrEnum):
    OVERLAP = "OVERLAP"
    DISJOINT = "DISJOINT"
    UNKNOWN = "UNKNOWN"
    UNSUPPORTED = "UNSUPPORTED"


class ScopeComparator(Protocol):
    scheme: str

    def compare(self, left: VersionValue, right: VersionValue) -> VersionComparisonResult: ...


@dataclass(frozen=True)
class VersionScopeCompatibilityRule:
    rule_id: str
    left_domain: VersionDomain
    right_domain: VersionDomain
    left_scheme: str
    right_scheme: str
    left_kinds: tuple[ScopeKind, ...]
    right_kinds: tuple[ScopeKind, ...]
    comparator: ScopeComparator

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or not self.rule_id.strip():
            raise ValueError("rule_id must be non-empty text.")
        if not isinstance(self.left_domain, VersionDomain) or not isinstance(self.right_domain, VersionDomain):
            raise TypeError("rule domains must be VersionDomain values.")
        if self.left_domain is VersionDomain.UNKNOWN or self.right_domain is VersionDomain.UNKNOWN:
            raise ValueError("compatibility rules require known domains.")
        for name in ("left_scheme", "right_scheme"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise ValueError("{} must be non-empty text.".format(name))
        for name in ("left_kinds", "right_kinds"):
            kinds = tuple(getattr(self, name))
            if not kinds or any(not isinstance(kind, ScopeKind) or kind not in (ScopeKind.POINT, ScopeKind.RANGE) for kind in kinds):
                raise ValueError("{} must contain POINT and/or RANGE.".format(name))
            object.__setattr__(self, name, tuple(dict.fromkeys(kinds)))
        if not callable(getattr(self.comparator, "compare", None)):
            raise TypeError("comparator must provide compare().")
        if getattr(self.comparator, "scheme", None) not in (self.left_scheme, self.right_scheme):
            raise ValueError("comparator scheme must match a declared rule scheme.")


@dataclass(frozen=True)
class VersionScopeCompatibilityResult:
    compatibility: VersionScopeCompatibility
    reason_code: str
    explanation: str
    left_claim_id: int
    right_claim_id: int
    rule_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.compatibility, VersionScopeCompatibility):
            raise TypeError("compatibility must be a VersionScopeCompatibility.")
        for name in ("reason_code", "explanation"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise ValueError("{} must be non-empty text.".format(name))
        if type(self.left_claim_id) is not int or self.left_claim_id <= 0 or type(self.right_claim_id) is not int or self.right_claim_id <= 0:
            raise ValueError("Claim IDs must be positive integers.")
        if self.rule_id is not None and (not isinstance(self.rule_id, str) or not self.rule_id.strip()):
            raise ValueError("rule_id must be non-empty text or None.")


class VersionScopeCompatibilityRegistry:
    """Applies only explicitly registered domain/scheme/kind combinations."""

    def __init__(self, rules: tuple[VersionScopeCompatibilityRule, ...] = ()) -> None:
        rules = tuple(rules)
        if any(not isinstance(rule, VersionScopeCompatibilityRule) for rule in rules):
            raise TypeError("rules must contain VersionScopeCompatibilityRule values.")
        selectors: set[tuple] = set()
        for rule in rules:
            rule_selectors: set[tuple] = set()
            for left_kind in rule.left_kinds:
                for right_kind in rule.right_kinds:
                    direct = (rule.left_domain, rule.left_scheme, left_kind,
                              rule.right_domain, rule.right_scheme, right_kind)
                    reverse = (direct[3], direct[4], direct[5], direct[0], direct[1], direct[2])
                    rule_selectors.add(direct)
                    rule_selectors.add(reverse)
            if selectors.intersection(rule_selectors):
                raise ValueError("overlapping version-scope compatibility rules.")
            selectors.update(rule_selectors)
        self._rules = tuple(sorted(rules, key=lambda rule: _selector(rule)))

    @property
    def rules(self) -> tuple[VersionScopeCompatibilityRule, ...]:
        return self._rules

    def compare(self, left: ClaimVersionScope, right: ClaimVersionScope) -> VersionScopeCompatibilityResult:
        if not isinstance(left, ClaimVersionScope) or not isinstance(right, ClaimVersionScope):
            raise TypeError("left and right must be ClaimVersionScope values.")
        if left.kind is ScopeKind.UNSPECIFIED or right.kind is ScopeKind.UNSPECIFIED:
            return self._result(left, right, VersionScopeCompatibility.UNKNOWN, "scope_unspecified", "At least one Claim has no interpreted version assertion.")
        if left.kind is ScopeKind.UNSUPPORTED or right.kind is ScopeKind.UNSUPPORTED:
            return self._result(left, right, VersionScopeCompatibility.UNSUPPORTED, "scope_unsupported", "At least one version assertion has unsupported semantics.")
        rule, reverse = self._find_rule(left, right)
        if rule is None:
            same = left.domain is right.domain and left.version_scheme == right.version_scheme
            status = VersionScopeCompatibility.UNKNOWN if same else VersionScopeCompatibility.UNSUPPORTED
            return self._result(left, right, status, "compatibility_rule_missing", "No exact compatibility rule covers these version domains and schemes.")
        result = _compare_scopes(left, right, rule, reverse)
        return self._result(left, right, result[0], result[1], result[2], rule.rule_id)

    def _find_rule(self, left: ClaimVersionScope, right: ClaimVersionScope) -> tuple[VersionScopeCompatibilityRule | None, bool]:
        for rule in self._rules:
            if _matches(rule, left, right, False):
                return rule, False
            if _matches(rule, left, right, True):
                return rule, True
        return None, False

    @staticmethod
    def _result(left, right, compatibility, reason, explanation, rule_id=None):
        return VersionScopeCompatibilityResult(compatibility, reason, explanation, left.claim_id, right.claim_id, rule_id)


# Deliberately empty until a source/domain/scheme relationship is verified.
PRODUCTION_VERSION_SCOPE_COMPATIBILITY_REGISTRY = VersionScopeCompatibilityRegistry()


def _selector(rule: VersionScopeCompatibilityRule) -> tuple:
    return (rule.left_domain.value, rule.right_domain.value, rule.left_scheme, rule.right_scheme,
            tuple(k.value for k in rule.left_kinds), tuple(k.value for k in rule.right_kinds))


def _matches(rule, left, right, reverse: bool) -> bool:
    ld, rd = (rule.right_domain, rule.left_domain) if reverse else (rule.left_domain, rule.right_domain)
    ls, rs = (rule.right_scheme, rule.left_scheme) if reverse else (rule.left_scheme, rule.right_scheme)
    lk, rk = (rule.right_kinds, rule.left_kinds) if reverse else (rule.left_kinds, rule.right_kinds)
    return left.domain is ld and right.domain is rd and left.version_scheme == ls and right.version_scheme == rs and left.kind in lk and right.kind in rk


def _compare_scopes(left, right, rule, reverse):
    left_scheme = rule.right_scheme if reverse else rule.left_scheme
    right_scheme = rule.left_scheme if reverse else rule.right_scheme
    def cmp(a: str, b: str, scheme_a: str, scheme_b: str) -> VersionComparisonOutcome | None:
        response = rule.comparator.compare(VersionValue(a, scheme_a), VersionValue(b, scheme_b))
        if not isinstance(response, VersionComparisonResult):
            raise TypeError("scope comparator must return VersionComparisonResult.")
        if not isinstance(response.outcome, VersionComparisonOutcome):
            raise TypeError("scope comparator returned an invalid outcome.")
        return None if response.outcome is VersionComparisonOutcome.UNSUPPORTED else response.outcome

    for scope, scheme in ((left, left_scheme), (right, right_scheme)):
        invalid = _validate_range(scope, scheme, cmp)
        if invalid is not None:
            return invalid

    if left.kind is ScopeKind.POINT and right.kind is ScopeKind.POINT:
        order = cmp(left.point_version, right.point_version, left_scheme, right_scheme)
        return _ordered_result(order, "point_comparison")
    if left.kind is ScopeKind.POINT:
        return _point_range(left.point_version, right, lambda a, b: cmp(a, b, left_scheme, right_scheme))
    if right.kind is ScopeKind.POINT:
        return _point_range(right.point_version, left, lambda a, b: cmp(a, b, right_scheme, left_scheme))
    # Ranges overlap unless one upper endpoint is provably before the other lower endpoint.
    if left.upper_bound is not None and right.lower_bound is not None:
        order = cmp(left.upper_bound, right.lower_bound, left_scheme, right_scheme)
        if order is None: return (VersionScopeCompatibility.UNSUPPORTED, "comparison_unsupported", "Comparator cannot compare required endpoints.")
        if order is VersionComparisonOutcome.LESS or (order is VersionComparisonOutcome.EQUAL and not (left.upper_inclusive and right.lower_inclusive)):
            return (VersionScopeCompatibility.DISJOINT, "ranges_disjoint", "The left range ends before the right range begins.")
    if right.upper_bound is not None and left.lower_bound is not None:
        order = cmp(right.upper_bound, left.lower_bound, right_scheme, left_scheme)
        if order is None: return (VersionScopeCompatibility.UNSUPPORTED, "comparison_unsupported", "Comparator cannot compare required endpoints.")
        if order is VersionComparisonOutcome.LESS or (order is VersionComparisonOutcome.EQUAL and not (right.upper_inclusive and left.lower_inclusive)):
            return (VersionScopeCompatibility.DISJOINT, "ranges_disjoint", "The right range ends before the left range begins.")
    return (VersionScopeCompatibility.OVERLAP, "ranges_overlap", "The ranges intersect under the registered comparator.")


def _validate_range(scope, scheme, compare):
    if scope.kind is not ScopeKind.RANGE or scope.lower_bound is None or scope.upper_bound is None:
        return None
    order = compare(scope.lower_bound, scope.upper_bound, scheme, scheme)
    if order is None:
        return (VersionScopeCompatibility.UNKNOWN, "range_boundary_comparison_unknown", "The comparator cannot establish internal RANGE ordering.")
    if order is VersionComparisonOutcome.GREATER:
        return (VersionScopeCompatibility.UNSUPPORTED, "range_bounds_inverted", "The RANGE lower bound is greater than its upper bound.")
    if order is VersionComparisonOutcome.EQUAL and not (scope.lower_inclusive and scope.upper_inclusive):
        return (VersionScopeCompatibility.UNSUPPORTED, "range_is_empty", "Equal RANGE bounds with an exclusive endpoint describe an empty scope.")
    return None


def _point_range(point, scope, cmp):
    for value, inclusive, lower in ((scope.lower_bound, scope.lower_inclusive, True), (scope.upper_bound, scope.upper_inclusive, False)):
        if value is None: continue
        order = cmp(point, value)
        if order is None: return (VersionScopeCompatibility.UNSUPPORTED, "comparison_unsupported", "Comparator cannot compare required endpoint.")
        if lower and (order is VersionComparisonOutcome.LESS or (order is VersionComparisonOutcome.EQUAL and not inclusive)):
            return (VersionScopeCompatibility.DISJOINT, "point_outside_range", "The point is below the range.")
        if not lower and (order is VersionComparisonOutcome.GREATER or (order is VersionComparisonOutcome.EQUAL and not inclusive)):
            return (VersionScopeCompatibility.DISJOINT, "point_outside_range", "The point is above the range.")
    return (VersionScopeCompatibility.OVERLAP, "point_in_range", "The point is inside the range.")


def _ordered_result(order, reason):
    if order is None:
        return (VersionScopeCompatibility.UNSUPPORTED, "comparison_unsupported", "Comparator cannot compare these versions.")
    return (VersionScopeCompatibility.OVERLAP if order is VersionComparisonOutcome.EQUAL else VersionScopeCompatibility.DISJOINT,
            reason, "Version scopes overlap." if order is VersionComparisonOutcome.EQUAL else "Version scopes are disjoint.")


__all__ = ["PRODUCTION_VERSION_SCOPE_COMPATIBILITY_REGISTRY", "ScopeComparator", "VersionScopeCompatibility", "VersionScopeCompatibilityRegistry", "VersionScopeCompatibilityResult", "VersionScopeCompatibilityRule"]
